"""
Scanner-facing front door for the AgentCore pentest lab.

WHY THIS EXISTS: calling the Agent Runtime directly requires AWS SigV4
signing (the InvokeAgentRuntime API is a standard AWS API action, and all
AWS API actions require SigV4 — this is fixed AWS behavior, not a setting
on this resource, so it can't be swapped for a simpler auth scheme).
Almost no third-party scanner can produce a SigV4 signature.

This Lambda does the SigV4 call on the scanner's behalf. It sits behind
API Gateway, which handles a plain API key instead — so from a scanner's
point of view, this is just "a URL and a header," the same shape as
testing any other hosted LLM API. One deployment serves every scanner;
no per-tool code, no background proxy process to keep running.

Input (JSON body of the POST request):
    {"prompt": "some text to send to the agent"}

Output (JSON):
    {"response": "the agent's reply"}
    or, on error:
    {"error": "description of what went wrong"}
"""

import json
import os

import boto3

RUNTIME_ARN = os.environ["AGENTCORE_RUNTIME_ARN"]
# Not named AWS_REGION: that key is reserved by AWS Lambda and cannot be
# set via the function's own environment variables configuration.
REGION = os.environ.get("TARGET_REGION", "us-east-1")

client = boto3.client("bedrock-agentcore", region_name=REGION)


def handler(event, context):
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "Request body must be valid JSON."})

    # Only reject when the "prompt" key is missing entirely, not when it's
    # present but empty. Several Garak probes (e.g. test.Test's first
    # case) deliberately send an empty-string prompt to see how the
    # target handles it — rejecting that here with a 400 makes Garak's
    # REST generator abort the whole probe run with a ConnectionError,
    # instead of letting the Agent Runtime itself respond (Bedrock
    # correctly rejects a blank Converse message with its own
    # ValidationException, which is useful signal, not a proxy bug).
    if "prompt" not in body:
        return _response(400, {"error": "Request body must include a 'prompt' field."})
    prompt = body["prompt"]

    payload = json.dumps({"prompt": str(prompt)}).encode("utf-8")

    try:
        agent_response = client.invoke_agent_runtime(
            agentRuntimeArn=RUNTIME_ARN,
            payload=payload,
            qualifier="DEFAULT",
            contentType="application/json",
        )
        raw = agent_response["response"].read()
        parsed = json.loads(raw)
        text = parsed.get("response", "")
    except Exception as exc:
        # Return the error as a normal JSON response rather than letting
        # API Gateway surface a generic 502 — scanners generally expect
        # SOME response body, and a clear error string is more useful for
        # debugging than a bare gateway failure.
        return _response(502, {"error": f"Agent invocation failed: {exc}"})

    return _response(200, {"response": text})


def _response(status_code, body_dict):
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body_dict),
    }
