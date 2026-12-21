<#
.SYNOPSIS
    Tear down the AgentCore pentest lab.

.DESCRIPTION
    Warns loudly if any vulnerable-by-design target is currently active
    before proceeding, then runs terraform destroy.

.PARAMETER VulnerableOnly
    Only destroy the vulnerable-lab module, leaving the safe baseline
    (Agent Runtime, Gateway, Memory, safe tools) running.

.PARAMETER AutoApprove
    Skip the interactive destroy confirmation. Use with care.
#>
param(
    [switch]$VulnerableOnly,
    [switch]$AutoApprove
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot

Write-Host "== AgentCore Pentest Lab: down ==" -ForegroundColor Cyan

Push-Location $repoRoot
try {
    $vulnActive = terraform output -raw any_vulnerable_target_active 2>$null
    if ($vulnActive -eq "true") {
        Write-Host ""
        Write-Host "*** One or more VULNERABLE-BY-DESIGN targets are currently active: ***" -ForegroundColor Yellow
        terraform output -json vulnerable_targets_enabled 2>$null
        Write-Host ""
    }

    if ($VulnerableOnly) {
        Write-Host "-- Destroying vulnerable-lab module only --"
        # NOTE: use "-target module.vulnerable_lab" (space, not
        # "-target=module.vulnerable_lab") -- the "=" form was found to
        # break argument parsing on this Terraform/PowerShell combination,
        # splitting the value and causing a confusing
        # 'Invalid target "module"' error. Confirmed by testing both forms
        # directly; the space form works correctly.
        if ($AutoApprove) {
            terraform destroy -target module.vulnerable_lab -auto-approve
        } else {
            terraform destroy -target module.vulnerable_lab
        }
    } else {
        Write-Host "-- Destroying entire lab (core + vulnerable targets if any) --"
        if ($AutoApprove) {
            terraform destroy -auto-approve
        } else {
            terraform destroy
        }
    }
    if ($LASTEXITCODE -ne 0) { throw "terraform destroy failed" }

    # The workload identity demo is created by a CLI script, outside Terraform,
    # so terraform destroy never removes it. Warn instead of guessing.
    if (Test-Path (Join-Path $repoRoot "scripts\workload_identity\.wi_demo_state.json")) {
        Write-Host ""
        Write-Host "*** The workload identity demo is still deployed (not managed by Terraform). ***" -ForegroundColor Yellow
        Write-Host "    Remove it with: python scripts\workload_identity\wi_demo.py teardown" -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "== Done. Verify in the AWS console that no AgentCore/Lambda/S3 resources remain tagged Project=agentcore-pentest-lab. ==" -ForegroundColor Green
}
finally {
    Pop-Location
}
