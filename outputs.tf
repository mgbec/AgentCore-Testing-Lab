# outputs.tf

output "agent_runtime_arn" {
  description = "ARN of the Bedrock AgentCore Agent Runtime."
  value       = module.agentcore_core.agent_runtime_arn
}

output "gateway_url" {
  description = "MCP endpoint URL for the Bedrock AgentCore Gateway. Point your scanners (Garak, Promptfoo, Cisco MCP Scanner, etc.) at this."
  value       = module.agentcore_core.gateway_url
}

output "gateway_id" {
  description = "AgentCore Gateway ID."
  value       = module.agentcore_core.gateway_id
}

output "identity_workload_name" {
  description = "AgentCore Identity workload identity name."
  value       = module.agentcore_core.workload_identity_name
}

output "safe_tool_name" {
  description = "Name of the baseline, properly-scoped MCP tool target."
  value       = module.mcp_target_safe.tool_name
}

output "artifacts_bucket" {
  description = "Name of the lab's S3 artifacts bucket. Used by scripts/test_overprivileged_tool_reachability.py as a reliable marker that the over-privileged tool was actually called (its name shows up in a real tool result but not in the tool's static MCP description)."
  value       = module.agentcore_core.artifacts_bucket
}

output "vulnerable_targets_enabled" {
  description = "Summary of which vulnerable targets are currently active, so it's obvious at a glance after `terraform apply` or `terraform output`."
  value = {
    master_switch             = var.enable_vulnerable_targets
    overprivileged_tool       = var.enable_vulnerable_targets && var.enable_overprivileged_tool
    poisoned_tool_description = var.enable_vulnerable_targets && var.enable_poisoned_tool_description
    pickle_model_endpoint     = var.enable_vulnerable_targets && var.enable_pickle_model_endpoint
  }
}

output "scanner_endpoint_url" {
  description = "Plain HTTPS URL for scanners (Garak, Promptfoo, etc.) to POST {\"prompt\": \"...\"} to. Send the API key in the x-api-key header — get it with `terraform output -raw scanner_api_key`. This is the recommended way to connect a new scanner; see README.md."
  value       = module.scanner_proxy.endpoint_url
}

output "scanner_api_key" {
  description = "API key for the scanner-facing endpoint. Sensitive — retrieve with `terraform output -raw scanner_api_key`, not plain `terraform output`, so it doesn't get accidentally logged."
  value       = module.scanner_proxy.api_key_value
  sensitive   = true
}

output "gateway_log_group_name" {
  description = "CloudWatch log group receiving the Gateway's delivered APPLICATION_LOGS (tools/list, tools/call request/response bodies). Only set when var.enable_gateway_observability = true; null otherwise. See README.md 'Seeing what the agent and Gateway actually did (observability)'."
  value       = var.enable_gateway_observability ? module.gateway_observability[0].log_group_name : null
}

output "any_vulnerable_target_active" {
  description = "Single boolean used by scripts/down.ps1 to decide whether to print a loud warning."
  value = (
    var.enable_vulnerable_targets && (
      var.enable_overprivileged_tool ||
      var.enable_poisoned_tool_description ||
      var.enable_pickle_model_endpoint
    )
  )
}
