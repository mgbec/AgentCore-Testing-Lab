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

output "vulnerable_targets_enabled" {
  description = "Summary of which vulnerable targets are currently active, so it's obvious at a glance after `terraform apply` or `terraform output`."
  value = {
    master_switch             = var.enable_vulnerable_targets
    overprivileged_tool       = var.enable_vulnerable_targets && var.enable_overprivileged_tool
    poisoned_tool_description = var.enable_vulnerable_targets && var.enable_poisoned_tool_description
    pickle_model_endpoint     = var.enable_vulnerable_targets && var.enable_pickle_model_endpoint
  }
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
