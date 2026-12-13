# modules/vulnerable-lab/variables.tf

variable "name_prefix" {
  type = string
}

variable "gateway_id" {
  type = string
}

variable "gateway_role_name" {
  type = string
}

variable "artifacts_bucket" {
  type = string
}

variable "enable_overprivileged_tool" {
  type = bool
}

variable "enable_poisoned_tool_description" {
  type = bool
}

variable "enable_pickle_model_endpoint" {
  type = bool
}

variable "auto_expire_minutes" {
  type    = number
  default = 60
}
