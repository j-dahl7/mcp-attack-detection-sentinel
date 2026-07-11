#Requires -Version 7.3
<#
.SYNOPSIS
    Deploys the MCP Attack Detection Sentinel Lab.

.DESCRIPTION
    Deploys analytics rules, hunting queries (saved searches), and workbook
    to a Microsoft Sentinel workspace for detecting MCP attack chains.

.PARAMETER ResourceGroup
    Resource group containing the Sentinel workspace.

.PARAMETER WorkspaceName
    Name of the Log Analytics workspace with Sentinel enabled.

.PARAMETER Destroy
    Removes all lab resources.

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "ccf-push-lab-rg" -WorkspaceName "ccf-push-lab-law"

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "ccf-push-lab-rg" -WorkspaceName "ccf-push-lab-law" -Destroy
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [string]$ResourceGroup,

    [Parameter(Mandatory = $true)]
    [string]$WorkspaceName,

    [switch]$Destroy
)

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true
$labPrefix = "LAB -"
$apiVersion = "2024-09-01"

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

function Get-SavedSearchDisplayName {
    param([Parameter(Mandatory)]$Search)

    if ($Search.PSObject.Properties.Name -contains 'displayName') {
        return [string]$Search.displayName
    }
    return [string]$Search.properties.displayName
}

# ── Resolve subscription and workspace ──────────────────────────────────────
$sub = (az account show --query id -o tsv)
if (-not $sub) {
    throw "Azure CLI is not authenticated. Run 'az login' first."
}

$sentinelExtension = az extension show --name sentinel --query version -o tsv 2>$null
if (-not $sentinelExtension) {
    throw "Azure CLI Sentinel extension is required. Install it with: az extension add --name sentinel"
}

$workspaceId = (az monitor log-analytics workspace show `
    --resource-group $ResourceGroup `
    --workspace-name $WorkspaceName `
    --query id -o tsv)

if (-not $workspaceId) {
    Write-Error "Workspace '$WorkspaceName' not found in resource group '$ResourceGroup'."
    return
}

$baseUri = "$workspaceId/providers/Microsoft.SecurityInsights"
$workbookId = Get-DeterministicGuid "mcp-attack-detection-sentinel/$sub/$ResourceGroup/$WorkspaceName/workbook"
Write-Host "`n╔══════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║   MCP Attack Detection — Sentinel Lab                   ║" -ForegroundColor Cyan
Write-Host "║   nineliveszerotrust.com                                ║" -ForegroundColor Cyan
Write-Host "╚══════════════════════════════════════════════════════════╝`n" -ForegroundColor Cyan
Write-Host "  Workspace : $WorkspaceName"
Write-Host "  RG        : $ResourceGroup"
Write-Host "  Sub       : $sub`n"
$operation = if ($Destroy) { "Remove the MCP lab analytics rules, saved searches, and workbook" } else { "Deploy the MCP lab analytics rules, saved searches, and workbook" }
if (-not $PSCmdlet.ShouldProcess("$WorkspaceName in $ResourceGroup (subscription $sub)", $operation)) {
    return
}

$rulesPath = Join-Path $PSScriptRoot ".." "analytics-rules"
$ruleFiles = @(Get-ChildItem -Path $rulesPath -Filter "*.json")
$huntingPath = Join-Path $PSScriptRoot ".." "hunting"
$huntingFiles = @(Get-ChildItem -Path $huntingPath -Filter "*.kql")
$expectedRuleIds = @($ruleFiles | ForEach-Object {
    Get-DeterministicGuid "mcp-attack-detection-sentinel/$($_.BaseName)"
})
$expectedRuleDisplayNames = @($ruleFiles | ForEach-Object {
    (Get-Content $_.FullName -Raw | ConvertFrom-Json).properties.displayName
})
$expectedSearchNames = @($huntingFiles.BaseName)

# ── Destroy path ────────────────────────────────────────────────────────────
if ($Destroy) {
    Write-Host "[*] Removing lab analytics rules..." -ForegroundColor Yellow
    $rules = az sentinel alert-rule list `
        --resource-group $ResourceGroup `
        --workspace-name $WorkspaceName `
        --query "[?starts_with(displayName, '$labPrefix')]" -o json 2>$null | ConvertFrom-Json

    foreach ($rule in $rules) {
        if (($expectedRuleIds -contains $rule.name) -or
            ($expectedRuleDisplayNames -contains $rule.displayName)) {
            Write-Host "    [-] $($rule.displayName)" -ForegroundColor Red
            az rest --method delete `
                --url "$baseUri/alertRules/$($rule.name)?api-version=$apiVersion" 2>$null
        }
    }

    Write-Host "[*] Removing lab saved searches..." -ForegroundColor Yellow
    $searches = az monitor log-analytics workspace saved-search list `
        --resource-group $ResourceGroup `
        --workspace-name $WorkspaceName -o json 2>$null | ConvertFrom-Json

    foreach ($search in (Get-SavedSearchItems $searches)) {
        $searchName = Get-SavedSearchName $search
        if ((Get-SavedSearchCategory $search) -eq "MCP Attack Detection Lab" -and
            $expectedSearchNames -contains $searchName) {
            Write-Host "    [-] $(Get-SavedSearchDisplayName $search)" -ForegroundColor Red
            az monitor log-analytics workspace saved-search delete `
                --resource-group $ResourceGroup `
                --workspace-name $WorkspaceName `
                --name $searchName -y 2>$null
        }
    }

    Write-Host "[*] Removing lab workbook..." -ForegroundColor Yellow
    $workbooks = az resource list `
        --resource-group $ResourceGroup `
        --resource-type "Microsoft.Insights/workbooks" -o json 2>$null | ConvertFrom-Json

    foreach ($wb in $workbooks) {
        if ($wb.name -eq $workbookId -or $wb.name -like "mcp-security-posture-*") {
            Write-Host "    [-] $($wb.name)" -ForegroundColor Red
            az resource delete --ids $wb.id 2>$null
        }
    }

    Write-Host "`n[✓] Lab resources removed.`n" -ForegroundColor Green
    return
}

# ── Deploy Analytics Rules ──────────────────────────────────────────────────
Write-Host "[1/3] Deploying analytics rules..." -ForegroundColor Cyan

$existingRules = az sentinel alert-rule list `
    --resource-group $ResourceGroup `
    --workspace-name $WorkspaceName -o json 2>$null | ConvertFrom-Json

foreach ($file in $ruleFiles) {
    $ruleBody = Get-Content $file.FullName -Raw | ConvertFrom-Json
    $displayName = $ruleBody.properties.displayName
    $ruleId = Get-DeterministicGuid "mcp-attack-detection-sentinel/$($file.BaseName)"

    Write-Host "    [+] $displayName" -ForegroundColor Green

    $body = $ruleBody | ConvertTo-Json -Depth 20 -Compress
    $tempFile = [System.IO.Path]::GetTempFileName()
    $body | Set-Content -Path $tempFile -Encoding utf8

    try {
        az rest --method put `
            --url "$baseUri/alertRules/${ruleId}?api-version=$apiVersion" `
            --body "@$tempFile" 2>$null
    }
    finally {
        Remove-Item $tempFile -Force -ErrorAction SilentlyContinue
    }

    # Earlier lab releases used a fresh GUID on every deployment. Remove only
    # exact legacy duplicates after the deterministic replacement succeeds.
    $legacyRules = @($existingRules | Where-Object {
        $_.displayName -eq $displayName -and $_.name -ne $ruleId
    })
    foreach ($legacyRule in $legacyRules) {
        Write-Host "    [~] Removing legacy duplicate $($legacyRule.name)" -ForegroundColor Yellow
        az rest --method delete `
            --url "$baseUri/alertRules/$($legacyRule.name)?api-version=$apiVersion" 2>$null
    }
}

# ── Deploy Hunting Queries (Saved Searches) ─────────────────────────────────
Write-Host "`n[2/3] Deploying hunting queries..." -ForegroundColor Cyan

foreach ($file in $huntingFiles) {
    $query = Get-Content $file.FullName -Raw
    $name = $file.BaseName
    $displayName = $name -replace "-", " " -replace "asi0?(\d+)", 'ASI$1' -replace "(\w)", { $_.Value.ToUpper() }

    $functionAlias = $name -replace '[^A-Za-z0-9_]', '_'

    Write-Host "    [+] $name" -ForegroundColor Green

    az monitor log-analytics workspace saved-search create `
        --resource-group $ResourceGroup `
        --workspace-name $WorkspaceName `
        --name $name `
        --display-name $displayName `
        --category "MCP Attack Detection Lab" `
        --query $query `
        --function-alias $functionAlias 2>$null | Out-Null
}

# ── Deploy Workbook ─────────────────────────────────────────────────────────
Write-Host "`n[3/3] Deploying workbook..." -ForegroundColor Cyan

$workbookPath = Join-Path $PSScriptRoot ".." "workbook" "mcp-security-posture.json"

if (Test-Path $workbookPath) {
    $workbookContent = Get-Content $workbookPath -Raw
    $workbookLocation = az group show --name $ResourceGroup --query location -o tsv

    # Preserve the deterministic workbook and remove only the random-name
    # prefix used by older versions of this same lab.
    $existingWorkbooks = az resource list `
        --resource-group $ResourceGroup `
        --resource-type "Microsoft.Insights/workbooks" -o json 2>$null | ConvertFrom-Json
    $legacyWorkbooks = @($existingWorkbooks | Where-Object {
        $_.name -like "mcp-security-posture-*" -and $_.name -ne $workbookId
    })

    $workbookBody = @{
        location   = $workbookLocation
        tags       = @{
            lab = "mcp-attack-detection-sentinel"
        }
        kind       = "shared"
        properties = @{
            displayName    = "MCP Attack Detection — Security Posture"
            serializedData = $workbookContent
            category       = "sentinel"
            sourceId       = $workspaceId
        }
    } | ConvertTo-Json -Depth 10 -Compress

    $tempFile = [System.IO.Path]::GetTempFileName()
    $workbookBody | Set-Content -Path $tempFile -Encoding utf8

    try {
        az rest --method put `
            --url "/subscriptions/$sub/resourceGroups/$ResourceGroup/providers/Microsoft.Insights/workbooks/${workbookId}?api-version=2023-06-01" `
            --body "@$tempFile" 2>$null
    }
    finally {
        Remove-Item $tempFile -Force -ErrorAction SilentlyContinue
    }
    foreach ($legacyWorkbook in $legacyWorkbooks) {
        Write-Host "    [~] Removing legacy workbook $($legacyWorkbook.name)" -ForegroundColor Yellow
        az resource delete --ids $legacyWorkbook.id 2>$null
    }
    Write-Host "    [+] MCP Attack Detection — Security Posture" -ForegroundColor Green
}

# ── Summary ─────────────────────────────────────────────────────────────────
Write-Host "`n╔══════════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "║   Lab deployment complete                                ║" -ForegroundColor Green
Write-Host "╠══════════════════════════════════════════════════════════╣" -ForegroundColor Green
Write-Host "║   Analytics Rules : $($ruleFiles.Count) deployed" -ForegroundColor Green
Write-Host "║   Hunting Queries : $($huntingFiles.Count) deployed" -ForegroundColor Green
Write-Host "║   Workbook        : 1 deployed" -ForegroundColor Green
Write-Host "╚══════════════════════════════════════════════════════════╝`n" -ForegroundColor Green
Write-Host "  Open Microsoft Sentinel > Analytics to see the rules."
Write-Host "  Open Microsoft Sentinel > Hunting to run the queries."
Write-Host "  Open Microsoft Sentinel > Workbooks to view the dashboard.`n"
