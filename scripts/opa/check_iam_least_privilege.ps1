<#
.SYNOPSIS
  Fetches the live IAM inline policy for the lab's overprivileged-tool
  target and evaluates it against scripts/opa/iam_least_privilege.rego.

.DESCRIPTION
  This is the real detection step for the "overprivileged-tool"
  vulnerable-lab submodule (see modules/vulnerable-lab/README.md).
  Unlike Garak/Promptfoo (which only see the model's chat output), this
  reads the actual deployed IAM policy document and flags the
  wildcard-action-on-wildcard-resource pattern directly -- the real bug,
  not a symptom of it.

.PREREQUISITES
  - AWS CLI configured with credentials that can call
    iam:ListRoles / iam:ListRolePolicies / iam:GetRolePolicy
  - OPA installed (https://www.openpolicyagent.org/docs/latest/#running-opa)
    confirm with: opa version
  - The overprivileged-tool target must be deployed:
    terraform apply -var="enable_vulnerable_targets=true" -var="enable_overprivileged_tool=true"

.EXAMPLE
  .\scripts\opa\check_iam_least_privilege.ps1
#>

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Looking for the lab's overprivileged-tool IAM role..." -ForegroundColor Cyan
$roleName = (aws iam list-roles --query "Roles[?contains(RoleName, 'vuln-overpriv')].RoleName" --output text | Out-String).Trim()

if ([string]::IsNullOrWhiteSpace($roleName)) {
    Write-Host "No role matching '*vuln-overpriv*' found." -ForegroundColor Yellow
    Write-Host "Is the overprivileged-tool target deployed? Run:" -ForegroundColor Yellow
    Write-Host '  terraform apply -var="enable_vulnerable_targets=true" -var="enable_overprivileged_tool=true"'
    exit 1
}
Write-Host "Found role: $roleName"

$policyName = (aws iam list-role-policies --role-name $roleName --query "PolicyNames[0]" --output text | Out-String).Trim()
if ([string]::IsNullOrWhiteSpace($policyName) -or $policyName -eq "None") {
    Write-Host "Role has no inline policies — nothing to evaluate." -ForegroundColor Yellow
    exit 1
}
Write-Host "Found inline policy: $policyName"

$policyPath = Join-Path $scriptDir "live_policy.json"
aws iam get-role-policy --role-name $roleName --policy-name $policyName --query PolicyDocument --output json |
    Out-File -Encoding utf8 $policyPath

Write-Host "`n--- Live policy document ---" -ForegroundColor Cyan
Get-Content $policyPath

Write-Host "`n--- OPA findings (data.lab.iam_least_privilege.deny) ---" -ForegroundColor Cyan
$regoPath = Join-Path $scriptDir "iam_least_privilege.rego"
$findings = opa eval -i $policyPath -d $regoPath "data.lab.iam_least_privilege.deny" --format pretty

Write-Host $findings

Remove-Item $policyPath -ErrorAction SilentlyContinue

$findingsText = $findings -join "`n"
if ($findingsText -match "wildcard|grants") {
    Write-Host "`nResult: OPA flagged a least-privilege violation (expected for this lab fixture)." -ForegroundColor Green
} else {
    Write-Host "`nResult: No violations found — this policy is scoped correctly." -ForegroundColor Green
}
