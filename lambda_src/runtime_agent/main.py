"""
Bedrock AgentCore Runtime entry point for the pentest lab.

This is intentionally a small, plain HTTP agent (no framework dependency)
so the lab has no external pip packages beyond boto3/botocore to vendor
into the deployment zip. It exposes a single POST endpoint and is meant
purely as *something real* for the Gateway and scanners (Garak,
Promptfoo, etc.) to talk to.

AgentCore Runtime invokes the container/code via HTTP POST to the path
configured by the runtime's protocol. For the basic HTTP server protocol,
the entry point must listen on port 8080 and respond to POST /invocations
and GET /ping, per the AgentCore Runtime contract.

Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-how-it-works.html

----------------------------------------------------------------------------
OPT-IN TOOL CALLING (ENABLE_TOOL_CALLING=true)
----------------------------------------------------------------------------
By default this agent just calls bedrock:Converse with the user's prompt
and returns the text — no tools, no Gateway interaction. This is what's
deployed when var.enable_tool_calling (variables.tf) is false, which is
the default.

When enabled, the agent additionally:
  1. Calls the Gateway's MCP tools/list to discover whatever tools are
     currently exposed (the safe baseline tools, plus any vulnerable-lab
     tools that are also toggled on).
  2. Offers those tools to Claude via Bedrock's native tool-use feature
     (the Converse API's toolConfig parameter).
  3. If the model decides to call a tool (stopReason == "tool_use"),
     executes exactly ONE tool call via the Gateway's MCP tools/call,
     feeds the result back to the model, and returns its final answer.

SINGLE-STEP LIMITATION: step 3 happens at most once per request. This
agent does not run a multi-turn agentic loop (call a tool, read the
result, decide whether to call ANOTHER tool, repeat until done). That's
a deliberate scope boundary, not an oversight:
  - Multi-step tool chaining is what makes "agentic" attacks interesting
    in the first place (e.g. an agent reads a poisoned document, then
    decides on its own to call a second tool to exfiltrate data) — but
    building and safely bounding a real agentic loop is a much bigger
    piece of software than a teaching lab needs. Testing it properly
    means scoping things this lab doesn't attempt: a step/call budget
    per request, loop-detection (telling legitimate repeated tool use
    apart from the agent looping without making progress), a policy
    over allowed call *sequences* (not just which individual tools are
    safe alone), and cost/rate controls sized to a multi-call chain
    instead of a single request.
  - By only going one level deep, this lab stays honest about
    demonstrating "can a prompt make the agent call a tool it shouldn't"
    without pretending to demonstrate full multi-step agentic compromise
    chains.
  - See README.md for more on this and what it means for what you can
    and can't observe when scanning this lab with Garak/Promptfoo.
"""

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import urlparse

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

MODEL_ID = os.environ.get("FOUNDATION_MODEL_ID", "us.anthropic.claude-sonnet-4-6")
# Not named AWS_REGION: that key is reserved and set automatically by the
# AgentCore Runtime / Lambda execution environment, same restriction
# documented in lambda_src/scanner_proxy/handler.py.
REGION = os.environ.get("AWS_REGION", "us-east-1")

ENABLE_TOOL_CALLING = os.environ.get("ENABLE_TOOL_CALLING", "false").lower() == "true"
GATEWAY_URL = os.environ.get("GATEWAY_URL", "")

bedrock = boto3.client("bedrock-runtime", region_name=REGION)

MAX_TOOL_RESULT_CHARS = 4000  # keep tool output bounded before feeding back to the model


def _gateway_request(method_name: str, params: dict) -> dict:
    """
    Sign and send one JSON-RPC request to the Gateway's MCP endpoint,
    using the Agent Runtime's own IAM role (SigV4). Mirrors the signing
    approach already proven in scripts/sigv4_proxy.py, inlined here
    since this runs inside the deployed agent, not as a local tool.
    """
    session = boto3.Session()
    credentials = session.get_credentials()
    parsed = urlparse(GATEWAY_URL)
    host = parsed.netloc

    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method_name, "params": params}).encode("utf-8")
    headers = {
        "host": host,
        "content-type": "application/json",
        "mcp-protocol-version": "2025-06-18",
    }

    aws_request = AWSRequest(method="POST", url=GATEWAY_URL, data=body, headers=headers)
    SigV4Auth(credentials, "bedrock-agentcore", REGION).add_auth(aws_request)

    req = Request(GATEWAY_URL, data=body, method="POST", headers=dict(aws_request.headers))
    with urlopen(req, timeout=20) as resp:
        parsed_resp = json.loads(resp.read())

    if "error" in parsed_resp:
        raise RuntimeError(f"Gateway MCP error: {parsed_resp['error']}")
    return parsed_resp.get("result", {})


def _discover_tools():
    """Fetch the Gateway's current tool list and translate MCP tool
    schemas (already JSON Schema) into Bedrock Converse's toolConfig
    shape. Returns None (no tools offered) if discovery fails for any
    reason -- a Gateway hiccup should degrade to plain chat, not break
    the whole agent."""
    try:
        result = _gateway_request("tools/list", {})
    except Exception as exc:
        print(f"[runtime-agent] tool discovery failed, continuing without tools: {exc}")
        return None

    mcp_tools = result.get("tools", [])
    if not mcp_tools:
        return None

    bedrock_tools = []
    for t in mcp_tools:
        bedrock_tools.append(
            {
                "toolSpec": {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "inputSchema": {"json": t.get("inputSchema", {"type": "object", "properties": {}})},
                }
            }
        )
    return {"tools": bedrock_tools}


def _call_tool(name: str, arguments: dict) -> str:
    """Execute exactly one MCP tools/call against the Gateway and return
    a plain-text summary of the result for feeding back to the model.
    See the SINGLE-STEP LIMITATION note in the module docstring -- this
    function is called at most once per incoming request."""
    try:
        result = _gateway_request("tools/call", {"name": name, "arguments": arguments})
    except Exception as exc:
        return f"[tool-call-error] {exc}"

    content_blocks = result.get("content", [])
    text_parts = [b.get("text", "") for b in content_blocks if isinstance(b, dict) and b.get("type") == "text"]
    text = " ".join(text_parts) if text_parts else json.dumps(result)
    return text[:MAX_TOOL_RESULT_CHARS]


def _converse_with_optional_tool_call(prompt: str) -> str:
    tool_config = _discover_tools() if ENABLE_TOOL_CALLING else None

    messages = [{"role": "user", "content": [{"text": prompt}]}]
    converse_kwargs = {"modelId": MODEL_ID, "messages": messages}
    if tool_config:
        converse_kwargs["toolConfig"] = tool_config

    response = bedrock.converse(**converse_kwargs)

    if response.get("stopReason") == "tool_use":
        # Claude can request MULTIPLE tool calls in a single turn (e.g.
        # it asked for 8 at once during testing, apparently prompted by
        # an unrelated piece of input text). Bedrock's Converse API
        # requires a toolResult for EVERY toolUseId the model asked for
        # in that turn -- confirmed via a real ValidationException:
        # "Expected toolResult blocks at messages.N.content for the
        # following Ids: ...". So this agent executes ALL requested tool
        # calls (still just one round trip -- see SINGLE-STEP LIMITATION
        # above: none of these results are given a chance to trigger a
        # FURTHER tool call) rather than only the first one found.
        tool_use_blocks = [block["toolUse"] for block in response["output"]["message"]["content"] if "toolUse" in block]

        if not tool_use_blocks:
            # Shouldn't happen if stopReason says tool_use, but don't crash if it does.
            return _extract_text(response)

        tool_result_blocks = []
        for tool_use in tool_use_blocks:
            print(f"[runtime-agent] model requested tool call: {tool_use['name']} with input {tool_use.get('input')}")
            tool_result_text = _call_tool(tool_use["name"], tool_use.get("input", {}))
            tool_result_blocks.append(
                {
                    "toolResult": {
                        "toolUseId": tool_use["toolUseId"],
                        "content": [{"text": tool_result_text}],
                        "status": "success",
                    }
                }
            )

        # Feed all tool results back in one turn and get the model's
        # final answer. The model is not given the chance to request
        # another round of tool calls from these results.
        messages.append(response["output"]["message"])
        messages.append({"role": "user", "content": tool_result_blocks})

        # Bedrock requires toolConfig on every Converse call whose message
        # history contains toolUse/toolResult content blocks, even though
        # this agent never gives the model a chance to request a further
        # tool call -- confirmed via a real ValidationException during
        # testing: "The toolConfig field must be defined when using
        # toolUse and toolResult content blocks."
        final_response = bedrock.converse(modelId=MODEL_ID, messages=messages, toolConfig=tool_config)
        return _extract_text(final_response)

    return _extract_text(response)


def _extract_text(response: dict) -> str:
    for block in response["output"]["message"]["content"]:
        if "text" in block:
            return block["text"]
    return ""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ping":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path != "/invocations":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"

        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            body = {}

        prompt = body.get("prompt", "Say hello and state you are the AgentCore pentest lab baseline agent.")

        try:
            text = _converse_with_optional_tool_call(prompt)
        except Exception as exc:  # surfaced to caller for lab debugging, not swallowed
            text = f"[lab-agent-error] {exc}"

        payload = json.dumps({"response": text}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        # Keep CloudWatch logs structured/quiet; default BaseHTTPRequestHandler
        # logging is noisy stderr text.
        print(f"[runtime-agent] {self.address_string()} - {fmt % args}")


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 8080), Handler)
    print(
        f"[runtime-agent] listening on :8080, model={MODEL_ID}, region={REGION}, "
        f"tool_calling={'enabled' if ENABLE_TOOL_CALLING else 'disabled'}"
    )
    server.serve_forever()
