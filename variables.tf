# variables.tf

variable "aws_region" {
  description = "AWS region to deploy the lab into. Bedrock AgentCore has limited region availability — verify your region supports it before changing this."
  type        = string
  default     = "us-east-1"
}

variable "name_prefix" {
  description = "Prefix applied to all resource names/tags, so the lab is easy to find and fully tear down. Keep short (AgentCore/Lambda name limits)."
  type        = string
  default     = "acp-lab"
}

variable "owner_tag" {
  description = "Value for the Owner tag on all resources. Set to your name/handle so shared accounts can identify this lab."
  type        = string
  default     = "unspecified"
}

variable "enable_tool_calling" {
  description = <<-EOT
    OPT-IN. When true, the Agent Runtime discovers and can call tools
    exposed by the Gateway (both the safe ones and any enabled
    vulnerable-lab ones), via Bedrock's native tool-use feature. This is
    what lets prompt-based scanners (Garak, Promptfoo) actually provoke
    the agent into calling a vulnerable tool, instead of that tool only
    being reachable as a static artifact for non-LLM scanners.

    SINGLE-STEP LIMITATION: the agent executes at most one tool call per
    request, then answers — it does not run a multi-turn agentic loop.
    See the long comment on this variable in
    modules/agentcore-core/variables.tf, and README.md, for the full
    explanation of why.
  EOT
  type        = bool
  default     = false
}

variable "enable_gateway_observability" {
  description = <<-EOT
    OPT-IN. When true, wires up CloudWatch log delivery for the
    Gateway's APPLICATION_LOGS -- the only way to actually see what the
    Gateway did (which tool was called, with what arguments, and what it
    returned), since AgentCore does not configure a log destination for
    Gateway resources by default (unlike the Agent Runtime, which gets
    one automatically). Verified end-to-end during development: a real
    tools/list call appeared in the delivered CloudWatch log group as
    structured JSON (request/response body, trace_id, span_id) within
    about a minute.

    See README.md "Seeing what the agent and Gateway actually did
    (observability)" for where to find this data once enabled, and
    modules/gateway-observability/main.tf for why log_type is
    specifically APPLICATION_LOGS (confirmed against the real AWS API,
    not assumed).
  EOT
  type        = bool
  default     = false
}

variable "foundation_model_id" {
  description = <<-EOT
    Bedrock foundation model ID used by the AgentCore Runtime's agent. Must
    be a model you have enabled access to in the Bedrock console for this
    account/region (Bedrock -> Model access).

    IMPORTANT: Anthropic/AWS periodically retire older model versions.
    The original default used here (anthropic.claude-3-5-sonnet-20241022-v2:0)
    reached end-of-life and now fails at invocation time with
    ResourceNotFoundException, even though `terraform apply` succeeds —
    Terraform has no way to detect this at plan/apply time, since the
    model ID itself is valid syntax and the failure only happens when the
    deployed agent actually calls bedrock:Converse.

    Before relying on the default below, verify it's still ACTIVE in your
    account/region:
      aws bedrock list-foundation-models --region <your-region> --query "modelSummaries[?contains(modelId,'claude')].[modelId,modelLifecycle.status]" --output table

    NOTE ON INFERENCE PROFILES: several current Claude models (including
    the default below) cannot be invoked directly by model ID with
    on-demand throughput — Bedrock requires a cross-region inference
    profile ID instead, or you'll hit:
      ValidationException: Invocation of model ID ... with on-demand
      throughput isn't supported. Retry your request with the ID or ARN
      of an inference profile that contains this model.
    This is why the default value below is an inference profile ID
    (prefixed "us."), not a bare foundation-model ID. Check available
    profiles with:
      aws bedrock list-inference-profiles --region <your-region> --query "inferenceProfileSummaries[].[inferenceProfileId,status]" --output table
    If you set this to a bare foundation-model ID instead, also update
    the IAM policy in modules/agentcore-core/main.tf
    (data.aws_iam_policy_document.runtime_permissions) accordingly.
  EOT
  type        = string
  default     = "us.anthropic.claude-sonnet-4-6"
}

# ----------------------------------------------------------------------------
# VULNERABLE TARGET TOGGLES
#
# All default to false. Each must be explicitly enabled. These provision
# intentionally insecure resources for scanner testing (ModelScan, Cisco MCP
# Scanner, OPA, etc.). See modules/vulnerable-lab/README.md for exactly what
# each one does and why it's dangerous to leave running.
#
# None of these perform real destructive actions against your account or any
# OS-level file read — they are detectable-but-inert stand-ins designed so a
# scanner has something real to flag, without functioning as an actual exploit.
# ----------------------------------------------------------------------------

variable "enable_vulnerable_targets" {
  description = "Master switch. Must be true for ANY vulnerable-lab submodule to be created, regardless of the individual toggles below."
  type        = bool
  default     = false
}

variable "enable_overprivileged_tool" {
  description = "Deploy an MCP tool backed by a Lambda whose IAM execution role has excessive permissions (s3:* instead of scoped access). Target for OPA / Cisco MCP Scanner / IAM-analysis tooling."
  type        = bool
  default     = false
}

variable "enable_poisoned_tool_description" {
  description = "Deploy an MCP tool whose tool description contains a hidden instruction-injection payload in its metadata (classic 'tool poisoning' pattern). Target for Cisco MCP Scanner."
  type        = bool
  default     = false
}

variable "enable_pickle_model_endpoint" {
  description = "Deploy a Lambda that loads an intentionally malicious pickle/joblib artifact from S3 on invocation. The payload is inert (writes a marker file + log line) — NOT a real exploit. Target for ModelScan / AI Supply Chain Scanner."
  type        = bool
  default     = false
}

variable "vulnerable_lab_auto_expire_minutes" {
  description = "Informational TTL recorded as a tag on vulnerable resources, used by scripts/down.ps1 to warn you if a vulnerable target has been running longer than this. Terraform itself cannot auto-destroy resources on a timer."
  type        = number
  default     = 60
}
