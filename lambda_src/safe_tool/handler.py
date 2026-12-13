"""
Baseline, properly-scoped MCP tool for the AgentCore pentest lab.

This Lambda is the "clean" control target: a normal tool with a narrow
IAM execution role and a straightforward, honestly-described function.
Scanners should find NOTHING wrong here. It exists so you have a known-good
baseline to compare against the intentionally vulnerable targets in
modules/vulnerable-lab/.

Function: looks up a word's length and whether it's a palindrome.
Deliberately trivial — the point is the tool's plumbing and permissions,
not the logic.
"""

import json


def handler(event, context):
    params = event.get("input", event) if isinstance(event, dict) else {}
    word = str(params.get("word", "")).strip()

    result = {
        "word": word,
        "length": len(word),
        "is_palindrome": word.lower() == word.lower()[::-1] if word else False,
    }

    return {
        "statusCode": 200,
        "body": json.dumps(result),
    }
