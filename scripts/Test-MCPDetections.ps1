#Requires -Version 7.0
<#
.SYNOPSIS
    Validates only the exact MCP lab resources recorded in its manifest.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9._()\-]+$')]
    [string]$ResourceGroup,

    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9\-]+$')]
    [string]$WorkspaceName
)

$ErrorActionPreference = 'Stop'
$OwnerMarker = 'nine-lives-mcp-attack-detection-v1'
$StatePath = Join-Path (Split-Path -Parent $PSScriptRoot) '.mcp-attack-detection-state.json'
$RuleApiVersion = '2024-09-01'
$SavedSearchApiVersion = '2020-08-01'
$WorkbookApiVersion = '2023-06-01'
$failures = [System.Collections.Generic.List[string]]::new()

function Invoke-AzJson {
    param([Parameter(Mandatory)][string[]]$Arguments)
    try { $output = & az @Arguments 2>&1 }
    catch { throw 'Azure CLI read failed.' }
    if ($LASTEXITCODE -ne 0) {
        throw "Azure CLI read failed (exit $LASTEXITCODE)."
    }
    $text = ($output | Out-String).Trim()
    if (-not $text) { return $null }
    try { $resource = $text | ConvertFrom-Json -NoEnumerate -ErrorAction Stop }
    catch { throw 'Azure CLI returned invalid JSON.' }
    if ($resource -isnot [pscustomobject]) { throw 'Azure CLI returned an incomplete response.' }
    return $resource
}

function Test-ExactResource {
    param(
        [Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][scriptblock]$Validate
    )
    try {
        $resource = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', $Url, '--only-show-errors', '--output', 'json')
        if (-not (& $Validate $resource)) {
            $failures.Add("$Label has mismatched provenance or identity.")
            Write-Host "[FAIL] $Label" -ForegroundColor Red
            return
        }
        Write-Host "[PASS] $Label" -ForegroundColor Green
    }
    catch {
        $failures.Add("$Label is missing or unreadable.")
        Write-Host "[FAIL] $Label" -ForegroundColor Red
    }
}

if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) {
    throw "Validation requires the ownership manifest created by deployment: $StatePath"
}
try {
    $state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
}
catch {
    throw "Ownership manifest is invalid JSON: $StatePath"
}

$account = Invoke-AzJson -Arguments @('account', 'show', '--only-show-errors', '--output', 'json')
$workspace = Invoke-AzJson -Arguments @(
    'monitor', 'log-analytics', 'workspace', 'show',
    '--resource-group', $ResourceGroup,
    '--workspace-name', $WorkspaceName,
    '--only-show-errors', '--output', 'json'
)
$workspaceId = ([string]$workspace.id).TrimEnd('/')
. (Join-Path $PSScriptRoot 'LabManifest.ps1')
$desiredState = Get-DesiredManifest $account.id $ResourceGroup $WorkspaceName $workspaceId
Assert-DesiredManifest $state $desiredState

$baseUri = "$workspaceId/providers/Microsoft.SecurityInsights"
foreach ($rule in $state.rules) {
    $id = [string]$rule.id
    $url = "$baseUri/alertRules/$id`?api-version=$RuleApiVersion"
    Test-ExactResource -Label "analytics rule $id" -Url $url -Validate {
        param($resource)
        $resource.name -eq $id -and
            $resource.properties.description -match [regex]::Escape("[Owner: $OwnerMarker]")
    }
}

$expectedCategory = "MCP Attack Detection Lab [Owner: $OwnerMarker]"
foreach ($search in $state.savedSearches) {
    $name = [string]$search.name
    $encodedName = [uri]::EscapeDataString($name)
    $url = "$workspaceId/savedSearches/$encodedName`?api-version=$SavedSearchApiVersion"
    Test-ExactResource -Label "hunting query $name" -Url $url -Validate {
        param($resource)
        $resource.name.Split('/')[-1] -eq $name -and $resource.properties.category -eq $expectedCategory
    }
}

$workbookId = [string]$state.workbook.id
$workbookUrl = "$($state.workbook.resourceId)?api-version=$WorkbookApiVersion"
Test-ExactResource -Label "workbook $workbookId" -Url $workbookUrl -Validate {
    param($resource)
    $resource.name -eq $workbookId -and $resource.tags.owner -eq $OwnerMarker
}

if ($failures.Count -gt 0) {
    $failures | ForEach-Object { Write-Error $_ }
    exit 1
}

Write-Host 'All 13 exact owned resources passed validation.' -ForegroundColor Green
