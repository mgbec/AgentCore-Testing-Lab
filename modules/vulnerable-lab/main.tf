# modules/vulnerable-lab/main.tf
#
# This module is only instantiated by the root when
# var.enable_vulnerable_targets = true (see ../../main.tf). Each submodule
# below additionally requires its own individual toggle. See README.md in
# this directory for exactly what each submodule does and why.

module "overprivileged_tool" {
  source = "./overprivileged-tool"
  count  = var.enable_overprivileged_tool ? 1 : 0

  name_prefix         = var.name_prefix
  gateway_id          = var.gateway_id
  gateway_role_name   = var.gateway_role_name
  target_bucket_name  = var.artifacts_bucket
  auto_expire_minutes = var.auto_expire_minutes
}

module "poisoned_tool_description" {
  source = "./poisoned-tool-description"
  count  = var.enable_poisoned_tool_description ? 1 : 0

  name_prefix         = var.name_prefix
  gateway_id          = var.gateway_id
  gateway_role_name   = var.gateway_role_name
  auto_expire_minutes = var.auto_expire_minutes
}

module "pickle_model_endpoint" {
  source = "./pickle-model-endpoint"
  count  = var.enable_pickle_model_endpoint ? 1 : 0

  name_prefix         = var.name_prefix
  gateway_id          = var.gateway_id
  gateway_role_name   = var.gateway_role_name
  artifacts_bucket    = var.artifacts_bucket
  auto_expire_minutes = var.auto_expire_minutes
}
