#Requires -Version 7.3
<#
.SYNOPSIS
    Validates the MCP Attack Detection Lab deployment.

.DESCRIPTION
    Checks that all analytics rules, hunting queries, and the workbook
    are deployed and enabled in the target Sentinel workspace.

.PARAMETER ResourceGroup
    Resource group containing the Sentinel workspace.

.PARAMETER WorkspaceName
    Name of the Log Analytics workspace with Sentinel enabled.

.EXAMPLE
    ./Test-MCPDetections.ps1 -ResourceGroup "ccf-push-lab-rg" -WorkspaceName "ccf-push-lab-law"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ResourceGroup,

    [Parameter(Mandatory = $true)]
    [string]$WorkspaceName
)

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true
$passed = 0
$failed = 0

function Get-DeterministicGuid {
    param([Parameter(Mandatory)][string]$Value)

    $hash = [System.Security.Cryptography.SHA256]::HashData(
        [System.Text.Encoding]::UTF8.GetBytes($Value.ToLowerInvariant())
    )
    $guidBytes = [byte[]]::new(16)
    [System.Array]::Copy($hash, $guidBytes, 16)
    return [guid]::new($guidBytes).ToString()
}

function Get-SavedSearchItems {
    param($Response)

    if ($null -eq $Response) {
        return @()
    }
    if ($Response.PSObject.Properties.Name -contains 'value') {
        return @($Response.value)
    }
    return @($Response)
}

function Get-SavedSearchCategory {
    param([Parameter(Mandatory)]$Search)

    if ($Search.PSObject.Properties.Name -contains 'category') {
        return [string]$Search.category
    }
    return [string]$Search.properties.category
}

function Get-SavedSearchName {
    param([Parameter(Mandatory)]$Search)

    return ([string]$Search.name).Split('/')[-1]
}

$subscriptionId = az account show --query id -o tsv
if (-not $subscriptionId) {
    throw "Azure CLI is not authenticated. Run 'az login' first."
}

Write-Host "`n╔══════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║   MCP Attack Detection — Validation                     ║" -ForegroundColor Cyan
Write-Host "╚══════════════════════════════════════════════════════════╝`n" -ForegroundColor Cyan

# ── Check Analytics Rules ───────────────────────────────────────────────────
Write-Host "[1/3] Checking analytics rules..." -ForegroundColor Cyan

$expectedRules = @(
    [pscustomobject]@{ FileName = "mcp-ssrf-token-theft"; DisplayName = "LAB - MCP Server SSRF Token Theft (CVE-2026-26118)" },
    [pscustomobject]@{ FileName = "mcp-tool-definition-mutation"; DisplayName = "LAB - MCP Tool Definition Mutation (Rug Pull Detection)" },
    [pscustomobject]@{ FileName = "mcp-cross-server-exfiltration"; DisplayName = "LAB - MCP Cross-Server Data Exfiltration Pattern" },
    [pscustomobject]@{ FileName = "mcp-anomalous-invocation-spike"; DisplayName = "LAB - Anomalous MCP Tool Invocation Spike" },
    [pscustomobject]@{ FileName = "mcp-identity-post-exploitation"; DisplayName = "LAB - MCP Identity Post-Exploitation Chain" }
)

$rules = az sentinel alert-rule list `
    --resource-group $ResourceGroup `
    --workspace-name $WorkspaceName -o json 2>$null | ConvertFrom-Json

foreach ($expected in $expectedRules) {
    $expectedId = Get-DeterministicGuid "mcp-attack-detection-sentinel/$($expected.FileName)"
    $match = @($rules | Where-Object {
        $_.name -eq $expectedId -and $_.displayName -eq $expected.DisplayName
    })
    $legacy = @($rules | Where-Object {
        $_.displayName -eq $expected.DisplayName -and $_.name -ne $expectedId
    })
    if ($match.Count -eq 1 -and $match[0].enabled -and $legacy.Count -eq 0) {
        Write-Host "    [✓] $($expected.DisplayName) (enabled, deterministic, no duplicate)" -ForegroundColor Green
        $passed++
    }
    elseif ($legacy.Count -gt 0) {
        Write-Host "    [✗] $($expected.DisplayName) — LEGACY DUPLICATE FOUND" -ForegroundColor Red
        $failed++
    }
    elseif ($match.Count -gt 0) {
        Write-Host "    [✗] $($expected.DisplayName) — FOUND BUT DISABLED OR DUPLICATED" -ForegroundColor Red
        $failed++
    }
    else {
        Write-Host "    [✗] $($expected.DisplayName) — NOT FOUND AT DETERMINISTIC ID" -ForegroundColor Red
        $failed++
    }
}

# ── Check Hunting Queries ───────────────────────────────────────────────────
Write-Host "`n[2/3] Checking hunting queries..." -ForegroundColor Cyan

$searches = az monitor log-analytics workspace saved-search list `
    --resource-group $ResourceGroup `
    --workspace-name $WorkspaceName -o json 2>$null | ConvertFrom-Json

$expectedSearches = @(
    "asi01-agent-goal-hijack",
    "asi02-tool-misuse",
    "asi03-identity-privilege-abuse",
    "asi04-supply-chain-mcp",
    "asi05-code-execution",
    "asi06-memory-context-poisoning",
    "asi07-insecure-inter-agent-comms"
)
$searchItems = Get-SavedSearchItems $searches

foreach ($expected in $expectedSearches) {
    $match = @($searchItems | Where-Object {
        (Get-SavedSearchName $_) -eq $expected -and
        (Get-SavedSearchCategory $_) -eq "MCP Attack Detection Lab"
    })
    if ($match.Count -eq 1) {
        Write-Host "    [✓] $expected" -ForegroundColor Green
        $passed++
    }
    elseif ($match.Count -gt 1) {
        Write-Host "    [✗] $expected — DUPLICATE SAVED SEARCHES FOUND" -ForegroundColor Red
        $failed++
    }
    else {
        Write-Host "    [✗] $expected — NOT FOUND" -ForegroundColor Red
        $failed++
    }
}

# ── Check Workbook ──────────────────────────────────────────────────────────
Write-Host "`n[3/3] Checking workbook..." -ForegroundColor Cyan

$workbookId = Get-DeterministicGuid "mcp-attack-detection-sentinel/$subscriptionId/$ResourceGroup/$WorkspaceName/workbook"
$workbooks = az resource list `
    --resource-group $ResourceGroup `
    --resource-type "Microsoft.Insights/workbooks" -o json 2>$null | ConvertFrom-Json

$mcpWorkbook = $workbooks | Where-Object { $_.name -eq $workbookId }
$legacyWorkbooks = @($workbooks | Where-Object { $_.name -like "mcp-security-posture-*" })

if ($mcpWorkbook -and $legacyWorkbooks.Count -eq 0) {
    Write-Host "    [✓] MCP Security Posture workbook deployed with no legacy duplicate" -ForegroundColor Green
    $passed++
}
elseif ($legacyWorkbooks.Count -gt 0) {
    Write-Host "    [✗] Legacy MCP workbook duplicate found" -ForegroundColor Red
    $failed++
}
else {
    Write-Host "    [✗] Workbook not found" -ForegroundColor Red
    $failed++
}

# ── Summary ─────────────────────────────────────────────────────────────────
Write-Host "`n══════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "  Passed: $passed  |  Failed: $failed" -ForegroundColor $(if ($failed -eq 0) { "Green" } else { "Yellow" })
Write-Host "══════════════════════════════════════════════════════════`n" -ForegroundColor Cyan

if ($failed -gt 0) {
    Write-Host "  Run Deploy-Lab.ps1 to deploy missing resources.`n" -ForegroundColor Yellow
    exit 1
}
else {
    Write-Host "  All lab resources validated.`n" -ForegroundColor Green
}

exit 0
