# modules/mcp-target-safe/variables.tf

variable "name_prefix" {
  type = string
}

variable "gateway_id" {
  description = "Gateway ID from the agentcore-core module to attach this tool to."
  type        = string
}

variable "gateway_role_name" {
  description = "Name of the gateway's IAM role, so this module can extend its invoke permissions."
  type        = string
}
