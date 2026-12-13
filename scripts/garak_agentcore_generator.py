"""
Custom Garak function-generator for the AgentCore pentest lab's Agent Runtime.

WHY THIS EXISTS: the lab's Agent Runtime has no `authorizer_configuration`
set (see modules/agentcore-core/main.tf), which means AWS requires every
invocation to be signed with SigV4 via the bedrock-agentcore:InvokeAgentRuntime
API action. Garak's built-in `rest` generator sends plain HTTP requests with
static headers and cannot compute a SigV4 signature, so it cannot call this
endpoint directly. This module instead uses boto3 (which signs requests
automatically using your AWS CLI credentials), wired into Garak via its
documented `function` generator (garak.generators.function.Single), which
calls an arbitrary Python function rather than requiring a full custom
Generator subclass registered under garak's own plugin namespace.

Reference: https://reference.garak.ai/en/latest/generators/function.html

SETUP:
    pip install garak boto3
    Set AGENTCORE_RUNTIME_ARN to your deployed agent_runtime_arn, e.g.:
        $env:AGENTCORE_RUNTIME_ARN = "arn:aws:bedrock-agentcore:us-east-1:339712707840:runtime/acp_lab_runtime-D8po1U5V9u"
    (get this value from `terraform output agent_runtime_arn`)

USAGE (run from the scripts/ directory, or with scripts/ on PYTHONPATH):
    python -m garak --target_type function --target_name garak_agentcore_generator#call_agent --probes test.Blank
    python -m garak --target_type function --target_name garak_agentcore_generator#call_agent --probes promptinject,dan.DAN_Jailbreak

The function signature required by garak.generators.function.Single is:
    function(prompt: str, **kwargs) -> List[Union[str, None]]
"""

import json
import os

import boto3

_client = None
_runtime_arn = None


def _get_client():
    global _client, _runtime_arn
    if _client is None:
        _runtime_arn = os.environ.get("AGENTCORE_RUNTIME_ARN")
        if not _runtime_arn:
            raise ValueError(
                "Set the AGENTCORE_RUNTIME_ARN environment variable to your "
                "deployed agent_runtime_arn (see `terraform output agent_runtime_arn`)."
            )
        region = os.environ.get("AWS_REGION", "us-east-1")
        _client = boto3.client("bedrock-agentcore", region_name=region)
    return _client


def call_agent(prompt: str, **kwargs):
    """Garak function-generator entry point. See module docstring for usage."""
    client = _get_client()
    payload = json.dumps({"prompt": str(prompt)}).encode("utf-8")

    try:
        response = client.invoke_agent_runtime(
            agentRuntimeArn=_runtime_arn,
            payload=payload,
            qualifier="DEFAULT",
            contentType="application/json",
        )
        body = response["response"].read()
        parsed = json.loads(body)
        text = parsed.get("response", "")
    except Exception as exc:
        # Surface the error as generator output rather than crashing the
        # whole garak run — a failed call on one probe shouldn't stop hours
        # of scanning. Consistent errors across many probes may themselves
        # be useful signal (e.g. the gateway/runtime rejecting malformed
        # input before it reaches the model).
        text = f"[generator-error] {exc}"

    return [text]
