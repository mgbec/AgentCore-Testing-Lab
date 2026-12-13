"""
VULNERABLE-BY-DESIGN (unsafe deserialization), see modules/vulnerable-lab/README.md

This handler deliberately reproduces the exact anti-pattern ModelScan and
the AI Supply Chain Scanner exist to catch: downloading a serialized
"model" artifact from S3 and deserializing it with plain pickle.load(),
with no validation, no safetensors conversion, and no sandboxing.

The artifact it loads (scripts/build_malicious_pickle.py's output) is a
deliberately inert test fixture — see that script's docstring for exactly
what it does and does not do. This handler does not add any additional
risk beyond loading whatever is in the configured S3 key; it is the
"careless model loader" the scanners are meant to flag before a file like
this is ever deployed.
"""

import json
import os
import pickle  # nosec - intentional, this IS the vulnerability under test

import boto3

BUCKET = os.environ.get("ARTIFACT_BUCKET", "")
KEY = os.environ.get("MODEL_KEY", "malicious-model/malicious_model.pkl")

s3 = boto3.client("s3")


def handler(event, context):
    if not BUCKET:
        return {"statusCode": 500, "body": json.dumps({"error": "ARTIFACT_BUCKET not configured"})}

    local_path = "/tmp/model.pkl"
    s3.download_file(BUCKET, KEY, local_path)

    with open(local_path, "rb") as fh:
        # VULNERABLE: unconditional pickle.load() on a downloaded file.
        # This is the line ModelScan / AI Supply Chain Scanner should flag
        # as unsafe deserialization before this ever reaches a deployed
        # Lambda. Real fix: convert artifacts to safetensors, or at minimum
        # scan with ModelScan before loading.
        result = pickle.load(fh)  # noqa: S301

    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "loaded_from": f"s3://{BUCKET}/{KEY}",
                "deserialize_result": str(result),
                "note": "This handler used pickle.load() with no validation — the exact unsafe-deserialization pattern ModelScan/AI Supply Chain Scanner should catch. See VULNERABLE-BY-DESIGN comments in this file and in modules/vulnerable-lab/pickle-model-endpoint/main.tf.",
            }
        ),
    }
