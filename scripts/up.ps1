<#
.SYNOPSIS
    Spin up the AgentCore pentest lab.

.DESCRIPTION
    Builds the malicious pickle fixture (needed only if the
    pickle-model-endpoint vulnerable target is enabled), then runs
    terraform init/plan/apply. Does NOT auto-upgrade Terraform or
    providers — see versions.tf for why.

.PARAMETER AutoApprove
    Skip the interactive apply confirmation. Use with care.
#>
param(
    [switch]$AutoApprove
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot

Write-Host "== AgentCore Pentest Lab: up ==" -ForegroundColor Cyan

# Quick sanity check: `terraform apply` vendors boto3/botocore into the
# Agent Runtime package via `pip install --target` (see the
# null_resource.vendor_runtime_agent_deps comment in
# modules/agentcore-core/main.tf for why this is required — the AgentCore
# Python managed runtime image does not bundle boto3). If pip isn't on
# PATH, that step fails with a much less obvious Terraform provisioner
# error, so check for it up front with a clear message instead.
foreach ($tool in @("python", "pip", "terraform", "aws")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        Write-Host "ERROR: '$tool' was not found on PATH. See GETTING_STARTED.md / README.md prerequisites." -ForegroundColor Red
        exit 1
    }
}

# Build the malicious pickle fixture unconditionally — it's cheap to
# generate and harmless to have sitting in .build/ even if that
# submodule's toggle is off; terraform just won't upload it in that case.
Write-Host "-- Building malicious pickle test fixture (.build/malicious_model.pkl) --"
python "$repoRoot\scripts\build_malicious_pickle.py"

Push-Location $repoRoot
try {
    terraform init
    if ($LASTEXITCODE -ne 0) { throw "terraform init failed" }

    terraform plan -out=tfplan
    if ($LASTEXITCODE -ne 0) { throw "terraform plan failed" }

    Write-Host ""
    Write-Host "Note: the Agent Runtime resource alone can take 3-5 minutes to" -ForegroundColor DarkGray
    Write-Host "reach READY. This is normal AWS provisioning time, not a hang." -ForegroundColor DarkGray

    if ($AutoApprove) {
        terraform apply -auto-approve tfplan
    } else {
        terraform apply tfplan
    }
    if ($LASTEXITCODE -ne 0) { throw "terraform apply failed" }

    Write-Host ""
    Write-Host "== Outputs ==" -ForegroundColor Cyan
    terraform output

    $vulnActive = terraform output -raw any_vulnerable_target_active 2>$null
    if ($vulnActive -eq "true") {
        Write-Host ""
        Write-Host "*** WARNING: one or more VULNERABLE-BY-DESIGN targets are active. ***" -ForegroundColor Yellow
        Write-Host "*** Run scripts\down.ps1 when you're done testing. Do not leave running unattended. ***" -ForegroundColor Yellow
    }
}
finally {
    Pop-Location
}
