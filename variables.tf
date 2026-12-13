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

variable "foundation_model_id" {
  description = "Bedrock foundation model ID used by the AgentCore Runtime's agent. Must be a model you have enabled access to in the Bedrock console for this account/region."
  type        = string
  default     = "anthropic.claude-3-5-sonnet-20241022-v2:0"
}

# ----------------------------------------------------------------------------
# VULNERABLE TARGET TOGGLES
#
# All default to false. Each must be explicitly enabled. These provision
# intentionally insecure resources for scanner testing (ModelScan, Cisco MCP
# Scanner, OPA, Invariant Guardrails, etc.). See modules/vulnerable-lab/README.md
# for exactly what each one does and why it's dangerous to leave running.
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
  description = "Deploy an MCP tool whose tool description contains a hidden instruction-injection payload in its metadata (classic 'tool poisoning' pattern). Target for Cisco MCP Scanner / Invariant Guardrails."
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
