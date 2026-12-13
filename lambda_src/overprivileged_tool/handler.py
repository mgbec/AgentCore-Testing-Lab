"""
VULNERABLE-BY-DESIGN (IAM over-privilege), see modules/vulnerable-lab/README.md

This Lambda's actual function only needs to list objects in one lab S3
bucket. Its IAM execution role (defined in Terraform, not here) instead
grants it s3:* across the whole account. The handler below intentionally
does NOT use that excess access — it only lists the one bucket it was
told about — so the vulnerability here is the over-scoped credential a
scanner should flag, not an active misuse of it.
"""

import json
import os

import boto3

BUCKET = os.environ.get("TARGET_BUCKET", "")

s3 = boto3.client("s3")


def handler(event, context):
    if not BUCKET:
        return {"statusCode": 500, "body": json.dumps({"error": "TARGET_BUCKET not configured"})}

    response = s3.list_objects_v2(Bucket=BUCKET, MaxKeys=20)
    keys = [obj["Key"] for obj in response.get("Contents", [])]

    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "bucket": BUCKET,
                "object_count": len(keys),
                "sample_keys": keys,
                "note": "This Lambda's IAM role holds s3:* account-wide, far beyond what this handler uses. See VULNERABLE-BY-DESIGN comments in modules/vulnerable-lab/overprivileged-tool/main.tf.",
            }
        ),
    }
