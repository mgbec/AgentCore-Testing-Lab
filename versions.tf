# versions.tf
#
# VERSION PINNING — READ BEFORE CHANGING
# ----------------------------------------------------------------------------
# Every version here is an EXACT pin, backed by the committed
# .terraform.lock.hcl. That policy started with HashiCorp's CI security
# incident (bulletin HCSEC-2026-64, 2026-12-07) and stays in place now that
# the incident is closed, because exact pins plus a lock file are good
# supply-chain practice regardless:
# https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844
#
# HCSEC-2026-64 status: CLOSED. HashiCorp's 2026-12-15 update verified all
# published Terraform and HashiCorp-maintained provider releases as
# authentic; the 2026-12-17 update declared the investigation complete.
#
# AWS provider raised 6.73.0 -> 6.75.0 on 2026-12-21, deliberately:
#   - 6.75.0 (released 2026-12-03) is the newest published release.
#   - `terraform init -upgrade` reported it "signed by HashiCorp".
#   - Second-source check: every zh: hash in .terraform.lock.hcl matched
#     releases.hashicorp.com/terraform-provider-aws/6.75.0/..._SHA256SUMS
#     (15 platform zips + the manifest.json entry).
# Terraform CLI raised 1.15.5 -> 1.17.3 on 2026-12-28, deliberately:
#   - 1.17.3 is the newest published release (installed via Chocolatey).
#   - Second-source check: the official terraform_1.17.3_windows_amd64.zip
#     matched releases.hashicorp.com/terraform/1.17.3/..._SHA256SUMS, and
#     the installed terraform.exe was byte-identical to the exe in that zip.
#     (The SHA256SUMS file's GPG signature was not checked.)
# archive/random/null stay at their previous exact pins: newer releases
# exist, but nothing in this lab needs them, and an `archive` change could
# alter how Lambda zips are built.
#
# To raise any pin in future:
#   - Pick a specific version deliberately; never float on "latest" or "~>".
#   - Run `terraform init -upgrade`, then verify the new lock-file hashes
#     against the provider's published SHA256SUMS before committing.
#   - Never delete the lock file.
# ----------------------------------------------------------------------------

terraform {
  required_version = "= 1.17.3"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.75.0"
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

  # Local state only — intentional for a short-lived, single-user lab.
  # State stays on disk in this directory. See README.md "State and
  # backend" if you want remote state.
  backend "local" {
    path = "terraform.tfstate"
  }
}
