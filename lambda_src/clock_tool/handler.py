"""Baseline MCP tool: returns the current UTC time. No side effects."""

import json
from datetime import datetime, timezone


def handler(event, context):
    return {
        "statusCode": 200,
        "body": json.dumps({"utc_time": datetime.now(timezone.utc).isoformat()}),
    }
