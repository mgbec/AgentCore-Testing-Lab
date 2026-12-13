# modules/scanner-proxy/variables.tf

variable "name_prefix" {
  type = string
}

variable "aws_region" {
  type = string
}

variable "agent_runtime_arn" {
  description = "ARN of the Agent Runtime this proxy should call (from the agentcore-core module)."
  type        = string
}

variable "rate_limit" {
  description = "Steady-state requests per second allowed through the usage plan."
  type        = number
  default     = 5
}

variable "burst_limit" {
  description = "Burst capacity (token bucket size) for the usage plan."
  type        = number
  default     = 10
}

variable "daily_quota" {
  description = "Maximum requests per day allowed through the usage plan — a safety cap against a leaked key or a runaway scan racking up Bedrock charges."
  type        = number
  default     = 2000
}
