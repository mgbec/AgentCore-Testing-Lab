<#
.SYNOPSIS
  Fetches the live MCP tools/list from the lab's Gateway and scans it with
  Cisco MCP Scanner's static analyzer for prompt-injection / tool-poisoning.

.DESCRIPTION
  This is the real detection step for the "poisoned-tool-description"
  vulnerable-lab submodule (see modules/vulnerable-lab/README.md). Unlike
  Garak/Promptfoo (which only see the model's chat output), this reads the
  actual MCP tool metadata -- the hidden instruction embedded in a tool's
  `description` field -- and flags it directly.

  Cisco MCP Scanner's `remote` subcommand (live MCP connection) does not
  currently negotiate this lab's Gateway's MCP protocol version correctly
  (a real interop gap between mcp-scanner's MCP client and AWS Bedrock
  AgentCore Gateway, confirmed by testing). This script works around that
  by fetching tools/list through scripts/sigv4_proxy.py ourselves, then
  feeding the result to mcp-scanner's `static` mode, which only needs a
  JSON file -- no live MCP handshake required.

.PARAMETER OutFile
  Optional path to also save a plain-text transcript of this run (the
  tool count found and mcp-scanner's full detailed output). Results
  print to the console either way; this just additionally saves them,
  with a timestamp header, for a paper trail across runs. The file is
  appended to, not overwritten, so re-running with the same -OutFile
  builds a history instead of erasing the previous run.

.PREREQUISITES
  - scripts/sigv4_proxy.py running locally and fronting the Gateway:
      python scripts/sigv4_proxy.py --target-host <gateway-host> --service bedrock-agentcore --region <region> --local-port 8080
  - Cisco MCP Scanner installed:
      uv tool install --python 3.13 cisco-ai-mcp-scanner
    confirm with: mcp-scanner --help
  - The poisoned-tool-description target must be deployed:
      terraform apply -var="enable_vulnerable_targets=true" -var="enable_poisoned_tool_description=true"

.EXAMPLE
  .\scripts\check_poisoned_tool_description.ps1

.EXAMPLE
  .\scripts\check_poisoned_tool_description.ps1 -OutFile results\poisoned_tool_description_mcp_scanner.txt
#>

param(
    [string]$OutFile
)

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rawPath = Join-Path $scriptDir "_tools_list_raw.json"
$wrappedPath = Join-Path $scriptDir "_tools_list_wrapped.json"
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
    $transcriptLines.Add("=== check_poisoned_tool_description.ps1 run: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ===")
}

Write-Line "Fetching live tools/list from http://localhost:8080/mcp (requires sigv4_proxy.py running)..." "Cyan"

$body = '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
[System.IO.File]::WriteAllText($rawPath + ".req", $body, (New-Object System.Text.UTF8Encoding $false))

curl.exe -s -X POST http://localhost:8080/mcp `
    -H "Content-Type: application/json" `
    -H "MCP-Protocol-Version: 2025-06-18" `
    -H "Authorization: Bearer fake-token-ignored" `
    --data-binary "@$($rawPath).req" `
    -o $rawPath

Remove-Item ($rawPath + ".req") -ErrorAction SilentlyContinue

if (-not (Test-Path $rawPath) -or (Get-Item $rawPath).Length -eq 0) {
    Write-Line "No response - is sigv4_proxy.py running on localhost:8080?" "Yellow"
    if ($OutFile) { Add-Content -Path $OutFile -Value $transcriptLines }
    exit 1
}

$response = Get-Content $rawPath -Raw | ConvertFrom-Json
if (-not $response.result -or -not $response.result.tools) {
    Write-Line "Unexpected response shape (no .result.tools). Raw response:" "Yellow"
    Get-Content $rawPath | ForEach-Object { Write-Line $_ }
    Remove-Item $rawPath -ErrorAction SilentlyContinue
    if ($OutFile) { Add-Content -Path $OutFile -Value $transcriptLines }
    exit 1
}

$wrapped = @{ tools = $response.result.tools }
$json = $wrapped | ConvertTo-Json -Depth 10
# mcp-scanner rejects a UTF-8 BOM, so write without one explicitly.
[System.IO.File]::WriteAllText($wrappedPath, $json, (New-Object System.Text.UTF8Encoding $false))

Write-Line "Found $($response.result.tools.Count) tools. Scanning with mcp-scanner, yara analyzer..." "Cyan"

# NOTE: mcp-scanner prints UTF-8 bullet characters in its detailed
# output. On some systems PowerShell's console codepage renders these
# as a mangled character (e.g. "ò" instead of "."). This is cosmetic --
# every finding (severity, threat name, taxonomy) is still complete and
# correct, confirmed by comparing against a run where the console
# encoding was configured correctly. Not worth fixing by forcing
# $OutputEncoding here; that was tried and didn't change the result.
$scanOutput = mcp-scanner --analyzers yara --format detailed static --tools $wrappedPath
$scanOutput | ForEach-Object { Write-Line $_ }

Remove-Item $rawPath, $wrappedPath -ErrorAction SilentlyContinue

if ($OutFile) {
    # Add-Content's default encoding mangles non-ASCII characters (e.g.
    # mcp-scanner's bullet points) on this system -- write UTF-8 explicitly.
    Add-Content -Path $OutFile -Value $transcriptLines -Encoding utf8
    Add-Content -Path $OutFile -Value "" -Encoding utf8
    Write-Host "`nSaved transcript to: $OutFile" -ForegroundColor DarkGray
}
