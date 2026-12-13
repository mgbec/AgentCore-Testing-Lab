# modules/vulnerable-lab/outputs.tf

output "active_vulnerable_tools" {
  description = "Names of currently-enabled vulnerable tools, for quick visual confirmation after apply."
  value = compact([
    var.enable_overprivileged_tool ? "overprivileged-tool (s3:* wildcard IAM role)" : "",
    var.enable_poisoned_tool_description ? "poisoned-tool-description (MCP tool-poisoning metadata)" : "",
    var.enable_pickle_model_endpoint ? "pickle-model-endpoint (unsafe pickle.load deserialization)" : "",
  ])
}
