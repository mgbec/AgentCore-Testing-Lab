# modules/vulnerable-lab/poisoned-tool-description/variables.tf

variable "name_prefix" {
  type = string
}

variable "gateway_id" {
  type = string
}

variable "gateway_role_name" {
  type = string
}

variable "auto_expire_minutes" {
  type    = number
  default = 60
}
