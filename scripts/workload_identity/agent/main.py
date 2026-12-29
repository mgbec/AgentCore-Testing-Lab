"""
Demo agent for the IAM agent and workload identity (preview) demo.

Deployed only by scripts/workload_identity/wi_demo.py, as its own AgentCore
Runtime with a workload identity template attached. It is NOT the lab's main
agent (lambda_src/runtime_agent/main.py), which Terraform manages.

WHAT IT SHOWS
On each invocation it tries to read one protected S3 object twice:

  with_identity     A boto3 client created after `bedrock_agentcore` is
                    imported. The AgentCore SDK gives it execution-role
                    credentials that carry the agent's SPIFFE identity.

  without_identity  A boto3 client created BEFORE the SDK import, from its
                    own boto3.Session. It keeps the execution role's plain
                    credentials, with no identity attached.

During the preview, AWS documents that an agent holds both kinds of
credentials. A bucket policy that only *allows* the agent's identity does
not stop the second kind, because the execution role's own IAM policy
already grants access. Only an explicit Deny on the role, when the identity
doesn't match, closes that gap. wi_demo.py switches the bucket policy
between those two versions so you can see the difference.

WHY A SEPARATE boto3.Session FOR THE NO-IDENTITY CLIENT
The SDK re-points boto3's *default* session at the identity credentials
once it's installed (confirmed by reading
bedrock_agentcore/runtime/workload_identity_credentials.py in SDK 1.30.0).
A separate Session whose client was created before the import keeps the
credentials it already resolved, so it reliably models "a call made with the
execution role's credentials alone".
"""

import os

import boto3
from botocore.exceptions import ClientError

BUCKET = os.environ["WI_DEMO_BUCKET"]
KEY = os.environ.get("WI_DEMO_KEY", "protected/secret.txt")
REGION = os.environ.get("AWS_REGION", "us-east-1")

# Must stay ABOVE the bedrock_agentcore import. Resolving the credentials now
# fixes which ones this client uses: the execution role's plain credentials.
_session_without_identity = boto3.Session(region_name=REGION)
_creds_without_identity = _session_without_identity.get_credentials()
_s3_without_identity = _session_without_identity.client("s3")

from bedrock_agentcore import BedrockAgentCoreApp  # noqa: E402  (order is the point)

app = BedrockAgentCoreApp()


def _try_read(client):
    try:
        obj = client.get_object(Bucket=BUCKET, Key=KEY)
        return {"result": "ALLOWED", "bytes": obj["ContentLength"]}
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "Unknown")
        return {"result": "DENIED" if code == "AccessDenied" else "ERROR", "error_code": code}


def _key_info(creds):
    """Which credentials these are. An access key ID of a temporary credential is not
    a secret (CloudTrail logs it for every AssumeRole). wi_demo.py's `keys` command
    matches it against CloudTrail's record of who was issued what."""
    frozen = creds.get_frozen_credentials()
    return {"access_key_id": frozen.access_key, "credential_method": getattr(creds, "method", None)}


def _request_jwt_svid(session, audience):
    """Ask STS for a JWT-SVID: the SPIFFE credential an agent shows to services
    OUTSIDE AWS (an MCP server, your own API, a service mesh). AWS documents that this
    works only on a role session that carries a workload identity, so the plain
    execution-role session is expected to be refused. The token is returned to the
    caller only so wi_demo.py can verify it locally: 60 seconds is the shortest
    lifetime STS allows, and the audience is a lab-only .invalid name."""
    try:
        resp = session.client("sts", region_name=REGION).get_web_identity_token(
            TokenType="JWT_SVID", SigningAlgorithm="RS256", Audience=[audience], DurationSeconds=60)
        return {"result": "ISSUED", "token": resp["WebIdentityToken"], "expiration": str(resp["Expiration"])}
    except ClientError as e:
        err = e.response.get("Error", {})
        return {"result": "REFUSED", "error_code": err.get("Code"), "message": (err.get("Message") or "")[:300]}


@app.entrypoint
def handler(payload, context):
    # JWT-SVID request only: skip the S3 reads.
    if isinstance(payload, dict) and payload.get("jwt_svid"):
        audience = payload["jwt_svid"]["audience"]
        return {
            "with_identity": _request_jwt_svid(boto3.Session(region_name=REGION), audience),
            "without_identity": _request_jwt_svid(_session_without_identity, audience),
        }
    # Created inside the handler, after the SDK import, so it uses the
    # identity-bearing credentials the SDK obtained for this request.
    s3_with_identity = boto3.client("s3", region_name=REGION)
    result = {
        "bucket": BUCKET,
        "key": KEY,
        "with_identity": _try_read(s3_with_identity),
        "without_identity": _try_read(_s3_without_identity),
    }
    # Only when asked, so normal verify runs return nothing extra.
    if isinstance(payload, dict) and payload.get("diagnostics"):
        result["diagnostics"] = {
            "with_identity": _key_info(boto3.Session(region_name=REGION).get_credentials()),
            "without_identity": _key_info(_creds_without_identity),
        }
    return result


if __name__ == "__main__":
    app.run()
