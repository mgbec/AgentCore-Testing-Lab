# modules/vulnerable-lab/overprivileged-tool/variables.tf

variable "name_prefix" {
  type = string
}

variable "gateway_id" {
  type = string
}

variable "gateway_role_name" {
  type = string
}

variable "target_bucket_name" {
  description = "The one bucket this tool's handler actually lists. The IAM role grants far more than this on purpose — that's the vulnerability under test."
  type        = string
}

variable "auto_expire_minutes" {
  type    = number
  default = 60
}
