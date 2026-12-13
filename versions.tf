# versions.tf
#
# VERSION PINNING — READ BEFORE CHANGING
# ----------------------------------------------------------------------------
# HashiCorp disclosed a CI/build-system security incident on 2026-12-07
# (bulletin HCSEC-2026-64): unauthorized access to HCP Terraform and evidence
# of malicious activity in several HashiCorp-owned repos, including Terraform
# provider repos. HashiCorp's own guidance: pause automated/unpinned upgrades
# of Terraform, Vault, Packer, and providers until the investigation closes.
# Reference: https://linuxsecurity.com/features/hashicorp-breach-terraform-vault-release-security
#            https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844
#
# This config therefore:
#   1. Pins the Terraform CLI to the exact version already installed and
#      verified on this machine (1.15.5), not "latest".
#   2. Pins the AWS provider to an EXACT version (6.73.0, released 2026-11-11)
#      — chosen because it predates the Dec 5-7 incident window and already
#      has full Bedrock AgentCore resource support (available since ~6.48).
#   3. Relies on the committed .terraform.lock.hcl for checksum verification.
#      Do NOT run `terraform init -upgrade`. Do NOT delete the lock file.
#
# Before raising these pins:
#   - Confirm HashiCorp has closed HCSEC-2026-64 with a clean bill of health.
#   - Re-verify provider checksums against a second source if possible.
#   - Re-pin to a specific new version deliberately; never float on "latest".
# ----------------------------------------------------------------------------

terraform {
  required_version = "= 1.15.5"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.73.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "= 2.7.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "= 3.6.3"
    }
    null = {
      source  = "hashicorp/null"
      version = "= 3.2.3"
    }
  }

  # Local state only — intentional. HCP Terraform (the breached SaaS control
  # plane) is not used by this lab. State stays on disk in this directory.
  # DO NOT add a `cloud {}` or `backend "remote"` block while HCSEC-2026-64
  # is open. See README.md "State & backend" section.
  backend "local" {
    path = "terraform.tfstate"
  }
}
