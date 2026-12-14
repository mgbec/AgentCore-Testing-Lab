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
#>

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rawPath = Join-Path $scriptDir "_tools_list_raw.json"
$wrappedPath = Join-Path $scriptDir "_tools_list_wrapped.json"

Write-Host "Fetching live tools/list from http://localhost:8080/mcp (requires sigv4_proxy.py running)..." -ForegroundColor Cyan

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
    Write-Host "No response - is sigv4_proxy.py running on localhost:8080?" -ForegroundColor Yellow
    exit 1
}

$response = Get-Content $rawPath -Raw | ConvertFrom-Json
if (-not $response.result -or -not $response.result.tools) {
    Write-Host "Unexpected response shape (no .result.tools). Raw response:" -ForegroundColor Yellow
    Get-Content $rawPath
    Remove-Item $rawPath -ErrorAction SilentlyContinue
    exit 1
}

$wrapped = @{ tools = $response.result.tools }
$json = $wrapped | ConvertTo-Json -Depth 10
# mcp-scanner rejects a UTF-8 BOM, so write without one explicitly.
[System.IO.File]::WriteAllText($wrappedPath, $json, (New-Object System.Text.UTF8Encoding $false))

Write-Host "Found $($response.result.tools.Count) tools. Scanning with mcp-scanner, yara analyzer..." -ForegroundColor Cyan

mcp-scanner --analyzers yara --format detailed static --tools $wrappedPath

Remove-Item $rawPath, $wrappedPath -ErrorAction SilentlyContinue
