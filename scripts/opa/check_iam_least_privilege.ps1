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

.PARAMETER OutFile
  Optional path to also save a plain-text transcript of this run (the
  live policy document, the OPA findings, and the pass/fail summary).
  Results print to the console either way; this just additionally saves
  them, with a timestamp header, for a paper trail across runs. The file
  is appended to, not overwritten, so re-running with the same -OutFile
  builds a history instead of erasing the previous run.

.PREREQUISITES
  - AWS CLI configured with credentials that can call
    iam:ListRoles / iam:ListRolePolicies / iam:GetRolePolicy
  - OPA installed (https://www.openpolicyagent.org/docs/latest/#running-opa)
    confirm with: opa version
  - The overprivileged-tool target must be deployed:
    terraform apply -var="enable_vulnerable_targets=true" -var="enable_overprivileged_tool=true"

.EXAMPLE
  .\scripts\opa\check_iam_least_privilege.ps1

.EXAMPLE
  .\scripts\opa\check_iam_least_privilege.ps1 -OutFile results\overprivileged_tool_opa.txt
#>

param(
    [string]$OutFile
)

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$transcriptLines = [System.Collections.Generic.List[string]]::new()

function Write-Line {
    param(
        [string]$Text,
        [string]$Color = "White"
    )
    Write-Host $Text -ForegroundColor $Color
    $transcriptLines.Add($Text)
}

if ($OutFile) {
    $outDir = Split-Path -Parent $OutFile
    if ($outDir -and -not (Test-Path $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    $transcriptLines.Add("=== check_iam_least_privilege.ps1 run: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ===")
}

Write-Line "Looking for the lab's overprivileged-tool IAM role..." "Cyan"
$roleName = (aws iam list-roles --query "Roles[?contains(RoleName, 'vuln-overpriv')].RoleName" --output text | Out-String).Trim()

if ([string]::IsNullOrWhiteSpace($roleName)) {
    Write-Line "No role matching '*vuln-overpriv*' found." "Yellow"
    Write-Line "Is the overprivileged-tool target deployed? Run:" "Yellow"
    Write-Line '  terraform apply -var="enable_vulnerable_targets=true" -var="enable_overprivileged_tool=true"'
    if ($OutFile) { Add-Content -Path $OutFile -Value $transcriptLines }
    exit 1
}
Write-Line "Found role: $roleName"

$policyName = (aws iam list-role-policies --role-name $roleName --query "PolicyNames[0]" --output text | Out-String).Trim()
if ([string]::IsNullOrWhiteSpace($policyName) -or $policyName -eq "None") {
    Write-Line "Role has no inline policies - nothing to evaluate." "Yellow"
    if ($OutFile) { Add-Content -Path $OutFile -Value $transcriptLines }
    exit 1
}
Write-Line "Found inline policy: $policyName"

$policyPath = Join-Path $scriptDir "live_policy.json"
aws iam get-role-policy --role-name $roleName --policy-name $policyName --query PolicyDocument --output json |
    Out-File -Encoding utf8 $policyPath

Write-Line ""
Write-Line "--- Live policy document ---" "Cyan"
Get-Content $policyPath | ForEach-Object { Write-Line $_ }

Write-Line ""
Write-Line "--- OPA findings (data.lab.iam_least_privilege.deny) ---" "Cyan"
$regoPath = Join-Path $scriptDir "iam_least_privilege.rego"
$findings = opa eval -i $policyPath -d $regoPath "data.lab.iam_least_privilege.deny" --format pretty

$findings | ForEach-Object { Write-Line $_ }

Remove-Item $policyPath -ErrorAction SilentlyContinue

$findingsText = $findings -join "`n"
if ($findingsText -match "wildcard|grants") {
    Write-Line ""
    Write-Line "Result: OPA flagged a least-privilege violation (expected for this lab fixture)." "Green"
} else {
    Write-Line ""
    Write-Line "Result: No violations found - this policy is scoped correctly." "Green"
}

if ($OutFile) {
    # Add-Content's default encoding can mangle non-ASCII characters on
    # this system -- write UTF-8 explicitly for consistency.
    Add-Content -Path $OutFile -Value $transcriptLines -Encoding utf8
    Add-Content -Path $OutFile -Value "" -Encoding utf8
    Write-Host "`nSaved transcript to: $OutFile" -ForegroundColor DarkGray
}
