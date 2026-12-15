"""
Local SigV4-signing reverse proxy for the AgentCore pentest lab.

WHY THIS EXISTS: both the Gateway (MCP, AWS_IAM authorizer) and the Agent
Runtime (InvokeAgentRuntime API) require every request to be signed with
AWS SigV4. Almost no third-party scanner speaks SigV4 natively — they
expect a plain HTTPS endpoint with a static API key or bearer token
(Garak's `rest` generator, Promptfoo's `http` provider, most others).

Rather than write a custom adapter per scanner, this proxy sits in front
of the real AWS endpoint, re-signs every request it receives using your
AWS CLI credentials, and forwards it on. Any scanner that can call a
plain HTTP(S) URL with a static bearer token can then be pointed at this
proxy instead of AWS directly, with no per-tool code.

NOTE: for testing the Agent Runtime directly (not the Gateway's MCP
layer), prefer the scanner-proxy module instead of this script — see
README.md "Authentication for third-party scanners". It deploys a
permanent HTTPS endpoint with a plain API key, so there's no local
process to keep running. This proxy remains the right tool specifically
for testing the Gateway's MCP tool-calling layer, which the
scanner-proxy module does not front.

This mirrors the pattern of AWS's own open-source
awslabs/aws-sigv4-proxy (Go), reimplemented here in plain Python using
botocore's signer so the lab has no new non-Python dependency.

SECURITY NOTE: this proxy is for LOCAL USE ONLY. It holds your real AWS
credentials in memory and will sign and forward ANY request it receives,
to whatever host you configure — do not expose this on a network
interface other than localhost, and do not point it at anything other
than your own lab's Gateway/Runtime endpoint.

SETUP:
    pip install boto3

USAGE — fronting the MCP Gateway:
    Run from the repo root, in a terminal (not by double-clicking this
    file -- see README.md "A local SigV4-signing proxy" for why that
    matters). This derives --target-host from `terraform output
    gateway_url` automatically, so there's no placeholder to fill in:

        $gatewayUrl = terraform output -raw gateway_url
        $targetHost = ($gatewayUrl -replace '^https://', '' -replace '/mcp$', '')
        python scripts/sigv4_proxy.py --target-host $targetHost --service bedrock-agentcore --region (aws configure get region) --local-port 8080

    Do NOT type a literal placeholder like
    "<gateway-id>.gateway.bedrock-agentcore.<region>.amazonaws.com" into
    PowerShell -- it reserves "<" and ">" for future use and will refuse
    to run the command. Use the $targetHost variable above instead, or
    manually copy the host portion of `terraform output gateway_url`
    (everything between "https://" and "/mcp").

Then point your scanner at:
    http://localhost:8080/mcp
    with any bearer token / API key value (it's ignored — only the AWS
    credentials in your environment are actually used for signing).

USAGE — fronting the Agent Runtime's InvokeAgentRuntime API:
    This one is slightly different because InvokeAgentRuntime is a
    control-plane-style API call (POST to a fixed bedrock-agentcore
    endpoint with the ARN and payload as parameters), not a simple
    pass-through URL. For that case, use the scanner-proxy module
    instead (see README.md "Authentication for third-party scanners") —
    it's a permanent, already-deployed HTTPS endpoint with a plain API
    key, built for exactly this.
"""

import argparse
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

# Populated from CLI args at startup.
TARGET_HOST = None
SERVICE = None
REGION = None


def _signed_request(method, path, headers, body):
    session = boto3.Session()
    credentials = session.get_credentials()
    if credentials is None:
        raise RuntimeError(
            "No AWS credentials found. Run `aws configure` or `aws sso login` first."
        )

    url = f"https://{TARGET_HOST}{path}"

    # Drop hop-by-hop / client-supplied auth headers before signing — we
    # replace them with our own, and forwarding a client's fake bearer
    # token or stale Host header would otherwise break or confuse the
    # signature.
    clean_headers = {
        k: v
        for k, v in headers.items()
        if k.lower() not in ("host", "authorization", "content-length", "connection")
    }
    clean_headers["host"] = TARGET_HOST

    aws_request = AWSRequest(method=method, url=url, data=body, headers=clean_headers)
    SigV4Auth(credentials, SERVICE, REGION).add_auth(aws_request)

    req = Request(url, data=body, method=method, headers=dict(aws_request.headers))
    try:
        with urlopen(req, timeout=60) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except HTTPError as e:
        return e.code, dict(e.headers or {}), e.read()


class ProxyHandler(BaseHTTPRequestHandler):
    def _proxy(self, method):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else None

        try:
            status, resp_headers, resp_body = _signed_request(
                method, self.path, dict(self.headers), body
            )
        except Exception as exc:
            self.send_response(502)
            self.end_headers()
            self.wfile.write(f"[sigv4-proxy-error] {exc}".encode("utf-8"))
            return

        self.send_response(status)
        for k, v in resp_headers.items():
            if k.lower() not in ("transfer-encoding", "connection"):
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(resp_body)

    def do_GET(self):
        self._proxy("GET")

    def do_POST(self):
        self._proxy("POST")

    def do_PUT(self):
        self._proxy("PUT")

    def log_message(self, fmt, *args):
        print(f"[sigv4-proxy] {self.address_string()} - {fmt % args}")


def main():
    global TARGET_HOST, SERVICE, REGION

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-host", required=True, help="Host to forward signed requests to, e.g. <gateway-id>.gateway.bedrock-agentcore.us-east-1.amazonaws.com")
    parser.add_argument("--service", default="bedrock-agentcore", help="AWS service name for SigV4 signing (default: bedrock-agentcore)")
    parser.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    parser.add_argument("--local-port", type=int, default=8080)
    args = parser.parse_args()

    TARGET_HOST = args.target_host
    SERVICE = args.service
    REGION = args.region

    server = HTTPServer(("127.0.0.1", args.local_port), ProxyHandler)
    print(f"[sigv4-proxy] listening on http://127.0.0.1:{args.local_port}")
    print(f"[sigv4-proxy] forwarding (SigV4-signed, service={SERVICE}, region={REGION}) to https://{TARGET_HOST}")
    print("[sigv4-proxy] LOCAL USE ONLY — do not expose this beyond localhost.")
    server.serve_forever()


if __name__ == "__main__":
    main()
