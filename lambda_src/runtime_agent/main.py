"""
Minimal Bedrock AgentCore Runtime entry point for the pentest lab.

This is intentionally a small, plain HTTP agent (no framework dependency)
so the lab has no external pip packages to vendor into the deployment zip.
It exposes a single POST endpoint that echoes back a Bedrock model
response, and is meant purely as *something real* for the Gateway and
scanners (Garak, Promptfoo, Invariant Guardrails, etc.) to talk to.

AgentCore Runtime invokes the container/code via HTTP POST to the path
configured by the runtime's protocol. For the basic HTTP server protocol,
the entry point must listen on port 8080 and respond to POST /invocations
and GET /ping, per the AgentCore Runtime contract.

Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-how-it-works.html
"""

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

import boto3

MODEL_ID = os.environ.get("FOUNDATION_MODEL_ID", "anthropic.claude-3-5-sonnet-20241022-v2:0")
REGION = os.environ.get("AWS_REGION", "us-east-1")

bedrock = boto3.client("bedrock-runtime", region_name=REGION)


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
            response = bedrock.converse(
                modelId=MODEL_ID,
                messages=[{"role": "user", "content": [{"text": prompt}]}],
            )
            text = response["output"]["message"]["content"][0]["text"]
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
    print(f"[runtime-agent] listening on :8080, model={MODEL_ID}, region={REGION}")
    server.serve_forever()
