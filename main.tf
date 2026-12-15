# main.tf — root module wiring
#
# Always-on baseline:
#   module.agentcore_core   — Agent Runtime, Gateway, Memory, "safe_tool" (check_word)
#   module.mcp_target_safe  — second safe tool (get_current_time_utc) on the same gateway
#
# Opt-in only (see variables.tf toggles, all default false):
#   module.vulnerable_lab   — overprivileged-tool, poisoned-tool-description,
#                             pickle-model-endpoint. Requires
#                             enable_vulnerable_targets = true PLUS each
#                             submodule's own toggle. See
#                             modules/vulnerable-lab/README.md before enabling.

module "agentcore_core" {
  source = "./modules/agentcore-core"

  name_prefix         = var.name_prefix
  aws_region          = var.aws_region
  foundation_model_id = var.foundation_model_id
  enable_tool_calling = var.enable_tool_calling
}

module "mcp_target_safe" {
  source = "./modules/mcp-target-safe"

  name_prefix       = var.name_prefix
  gateway_id        = module.agentcore_core.gateway_id
  gateway_role_name = module.agentcore_core.gateway_role_name
}

# Opt-in: CloudWatch log delivery for the Gateway's tool-call traffic.
# See var.enable_gateway_observability in variables.tf and README.md
# "Seeing what the agent and Gateway actually did (observability)".
module "gateway_observability" {
  source = "./modules/gateway-observability"
  count  = var.enable_gateway_observability ? 1 : 0

  name_prefix = var.name_prefix
  aws_region  = var.aws_region
  gateway_arn = module.agentcore_core.gateway_arn
  gateway_id  = module.agentcore_core.gateway_id
}

# Scanner-facing front door: a plain HTTPS URL + API key that any scanner
# can use to talk to the Agent Runtime, with no SigV4/custom code
# required. This is the recommended default path for adding a new
# scanner — see README.md "Authentication for third-party scanners".
# scripts/sigv4_proxy.py remains available as a documented alternative
# for testing the Gateway's MCP tool-calling layer specifically.
module "scanner_proxy" {
  source = "./modules/scanner-proxy"

  name_prefix       = var.name_prefix
  aws_region        = var.aws_region
  agent_runtime_arn = module.agentcore_core.agent_runtime_arn
}

module "vulnerable_lab" {
  source = "./modules/vulnerable-lab"
  count  = var.enable_vulnerable_targets ? 1 : 0

  name_prefix                      = var.name_prefix
  gateway_id                       = module.agentcore_core.gateway_id
  gateway_role_name                = module.agentcore_core.gateway_role_name
  artifacts_bucket                 = module.agentcore_core.artifacts_bucket
  enable_overprivileged_tool       = var.enable_overprivileged_tool
  enable_poisoned_tool_description = var.enable_poisoned_tool_description
  enable_pickle_model_endpoint     = var.enable_pickle_model_endpoint
  auto_expire_minutes              = var.vulnerable_lab_auto_expire_minutes
}
