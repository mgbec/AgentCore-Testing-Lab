# modules/gateway-observability/variables.tf

variable "name_prefix" {
  type = string
}

variable "aws_region" {
  type = string
}

variable "gateway_arn" {
  description = "ARN of the AgentCore Gateway to deliver logs for (module.agentcore_core.gateway_arn)."
  type        = string
}

variable "gateway_id" {
  description = "ID of the AgentCore Gateway, used only to build a readable log-group name."
  type        = string
}

variable "log_retention_days" {
  description = "Retention for the Gateway's delivered CloudWatch log group. This is a lab, so a short retention is the sane default -- raise it if you want a longer local history."
  type        = number
  default     = 14
}
