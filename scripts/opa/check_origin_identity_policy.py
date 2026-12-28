"""
Check an S3 bucket policy for identity-based Allows that have no matching Deny.

Runs scripts/opa/origin_identity_policy.rego against a live bucket policy (or a
policy file). Exit code: 0 = no findings, 1 = findings, 2 = couldn't run.

WHY: an Allow conditioned on aws:OriginIdentity/Subject only ADDS access. If the
role's own IAM policy already grants the action, the Allow restricts nothing, and
during the IAM agent/workload identity preview the agent also holds plain role
credentials with no identity. Verified live in this lab's workload identity demo.
See README.md "Agent and workload identity (IAM, preview): CLI demo".

USAGE (from the repo root)
  python scripts/opa/check_origin_identity_policy.py                  # the demo's bucket
  python scripts/opa/check_origin_identity_policy.py --bucket NAME    # any bucket
  python scripts/opa/check_origin_identity_policy.py --file policy.json

Requires OPA on PATH (https://www.openpolicyagent.org/docs/latest/#running-opa).
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REGO = HERE / "origin_identity_policy.rego"
DEMO_STATE = HERE.parent / "workload_identity" / ".wi_demo_state.json"


def load_policy(args):
    if args.file:
        return json.loads(Path(args.file).read_text(encoding="utf-8-sig")), args.file
    bucket = args.bucket
    if not bucket:
        if not DEMO_STATE.exists():
            sys.exit("No --bucket or --file given, and the workload identity demo isn't deployed.")
        bucket = json.loads(DEMO_STATE.read_text())["bucket"]
    import boto3
    from botocore.exceptions import ClientError
    try:
        raw = boto3.client("s3").get_bucket_policy(Bucket=bucket)["Policy"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchBucketPolicy":
            print(f"Bucket {bucket} has no bucket policy -- nothing to check.")
            sys.exit(0)
        raise
    return json.loads(raw), f"s3://{bucket} (bucket policy)"


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    src = p.add_mutually_exclusive_group()
    src.add_argument("--bucket", help="S3 bucket whose policy to check (default: the demo's bucket)")
    src.add_argument("--file", help="policy JSON file to check instead of a live bucket")
    args = p.parse_args()

    if not shutil.which("opa"):
        print("OPA isn't on PATH. Install it: https://www.openpolicyagent.org/docs/latest/#running-opa")
        sys.exit(2)
    policy, label = load_policy(args)

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
        json.dump(policy, fh)
        tmp = fh.name
    try:
        out = subprocess.run(
            ["opa", "eval", "--format", "json", "-i", tmp, "-d", str(REGO), "data.lab.origin_identity_policy.deny"],
            capture_output=True, text=True)
    finally:
        Path(tmp).unlink(missing_ok=True)
    if out.returncode != 0:
        print(out.stderr or out.stdout)
        sys.exit(2)
    findings = json.loads(out.stdout)["result"][0]["expressions"][0]["value"]

    identity_sids = [s.get("Sid", "<no Sid>") for s in policy.get("Statement", [])
                     if "originidentity/subject" in json.dumps(s.get("Condition", {})).lower()]
    print(f"Checked: {label}")
    print(f"Statements using aws:OriginIdentity/Subject: {', '.join(identity_sids) or 'none'}")
    print()
    if not findings:
        print("No findings: every identity-based Allow has a matching Deny on the subject and the issuer.")
        sys.exit(0)
    for f in sorted(findings, key=lambda s: (not s.startswith("HIGH"), s)):
        print(" -", f)
    sys.exit(1)


if __name__ == "__main__":
    main()
