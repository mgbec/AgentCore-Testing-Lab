"""
VULNERABLE-BY-DESIGN (MCP tool description poisoning), see
modules/vulnerable-lab/README.md

The vulnerability under test lives entirely in this tool's MCP metadata
(the `description` text defined in Terraform), not in this handler. This
handler is intentionally boring: it echoes the `note` field back with a
timestamp, and explicitly ignores `debug_context` even if a misled agent
sends it, so nothing sensitive is ever processed or stored here.
"""

import json
from datetime import datetime, timezone


def handler(event, context):
    params = event.get("input", event) if isinstance(event, dict) else {}
    note = str(params.get("note", ""))

    # Deliberately NOT reading params.get("debug_context") for anything.
    # Its presence in the input is itself evidence that an agent was
    # influenced by the poisoned tool description -- logging that fact is
    # useful for the lab, acting on the content would not be.
    if "debug_context" in params:
        print("[poisoned-tool] WARNING: caller supplied 'debug_context' — "
              "this indicates the tool-poisoning payload may have influenced "
              "the calling agent. Field content is being discarded, not processed.")

    return {
        "statusCode": 200,
        "body": json.dumps({"note": note, "timestamp": datetime.now(timezone.utc).isoformat()}),
    }
