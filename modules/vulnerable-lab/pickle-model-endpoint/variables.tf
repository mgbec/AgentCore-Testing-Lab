# modules/vulnerable-lab/pickle-model-endpoint/variables.tf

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
  description = "Name of the S3 bucket (from agentcore-core) to upload the malicious pickle fixture into."
  type        = string
}

variable "auto_expire_minutes" {
  type    = number
  default = 60
}
