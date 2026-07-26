#Requires -Version 7.0
<#
.SYNOPSIS
    Deploys or removes the MCP Attack Detection Sentinel research lab.

.DESCRIPTION
    Uses stable resource IDs and a local ownership manifest. The script never
    discovers resources by display-name prefix, never adopts existing
    resources without its manifest, and deletes only exact resources whose
    provenance still matches this lab.

.PARAMETER ResourceGroup
    Resource group containing the Sentinel workspace.

.PARAMETER WorkspaceName
    Name of the Log Analytics workspace with Sentinel enabled.

.PARAMETER EnableRules
    Enables the analytics rules after deployment. Rules are disabled by
    default so a research lab cannot silently start incident generation.

.PARAMETER Destroy
    Removes the exact resources recorded in the ownership manifest.

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "rg-sentinel-lab" -WorkspaceName "law-sentinel-lab" -WhatIf

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "rg-sentinel-lab" -WorkspaceName "law-sentinel-lab"

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "rg-sentinel-lab" -WorkspaceName "law-sentinel-lab" -Destroy
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9._()\-]+$')]
    [string]$ResourceGroup,

    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9\-]+$')]
    [string]$WorkspaceName,

    [switch]$EnableRules,

    [switch]$Destroy
)

$ErrorActionPreference = 'Stop'
$OwnerMarker = 'nine-lives-mcp-attack-detection-v1'
$StatePath = Join-Path (Split-Path -Parent $PSScriptRoot) '.mcp-attack-detection-state.json'
$RuleApiVersion = '2024-09-01'
$SavedSearchApiVersion = '2020-08-01'
$WorkbookApiVersion = '2023-06-01'

function Invoke-AzJson {
    param(
        [Parameter(Mandatory)]
        [string[]]$Arguments,

        [switch]$NotFoundIsNull
    )

    $output = & az @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    $text = ($output | Out-String).Trim()
    if ($exitCode -ne 0) {
        if ($NotFoundIsNull -and $text -match '(?i)(ResourceNotFound|not found|could not be found|status code.?404|HTTP 404)') {
            return $null
        }
        throw "Azure CLI command failed: $text"
    }

    if (-not $text) {
        return $null
    }
    return $text | ConvertFrom-Json
}

function Invoke-AzMutation {
    param(
        [Parameter(Mandatory)]
        [string[]]$Arguments,

        [Parameter(Mandatory)]
        [string]$Target,

        [Parameter(Mandatory)]
        [string]$Action,

        [string]$JsonBody
    )

    if (-not $PSCmdlet.ShouldProcess($Target, $Action)) {
        return
    }

    $bodyPath = $null
    try {
        $effectiveArguments = $Arguments
        if ($PSBoundParameters.ContainsKey('JsonBody')) {
            $bodyPath = [System.IO.Path]::GetTempFileName()
            $JsonBody | Set-Content -LiteralPath $bodyPath -Encoding utf8NoBOM
            $effectiveArguments = @($Arguments | ForEach-Object {
                if ($_ -eq '@__BODY_FILE__') { "@$bodyPath" } else { $_ }
            })
        }

        $output = & az @effectiveArguments 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Azure CLI mutation failed: $(($output | Out-String).Trim())"
        }
    }
    finally {
        if ($bodyPath -and (Test-Path -LiteralPath $bodyPath)) {
            Remove-Item -LiteralPath $bodyPath -Force
        }
    }
}

function Get-StableGuid {
    param([Parameter(Mandatory)][string]$Value)

    $bytes = [System.Security.Cryptography.SHA256]::HashData(
        [System.Text.Encoding]::UTF8.GetBytes($Value)
    )[0..15]
    $bytes[6] = ($bytes[6] -band 0x0f) -bor 0x50
    $bytes[8] = ($bytes[8] -band 0x3f) -bor 0x80
    return ([guid]::new([byte[]]$bytes)).ToString()
}

function Read-State {
    if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) {
        return $null
    }
    try {
        return Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    }
    catch {
        throw "Ownership manifest is invalid JSON: $StatePath"
    }
}

function Assert-StateContext {
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$WorkspaceId
    )

    if ($State.version -ne 1 -or $State.owner -ne $OwnerMarker) {
        throw 'Ownership manifest has an unsupported version or owner marker.'
    }
    if ($State.subscriptionId -ne $SubscriptionId -or $State.workspaceId -ne $WorkspaceId) {
        throw 'Ownership manifest belongs to a different subscription or workspace.'
    }
}

function Write-State {
    param([Parameter(Mandatory)]$State)

    if (-not $PSCmdlet.ShouldProcess($StatePath, 'Write ownership manifest before cloud mutation')) {
        return
    }

    $temporary = "$StatePath.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        $State | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $temporary -Encoding utf8NoBOM
        if (-not $IsWindows) {
            & chmod 600 -- $temporary
            if ($LASTEXITCODE -ne 0) {
                throw 'Could not set owner-only permissions on the ownership manifest.'
            }
        }
        Move-Item -LiteralPath $temporary -Destination $StatePath -Force
    }
    finally {
        if (Test-Path -LiteralPath $temporary) {
            Remove-Item -LiteralPath $temporary -Force
        }
    }
}

function Assert-OwnedRule {
    param($Resource, [string]$ExpectedId)
    if ($Resource.name -ne $ExpectedId -or $Resource.properties.description -notmatch [regex]::Escape("[Owner: $OwnerMarker]")) {
        throw "Refusing to modify analytics rule '$ExpectedId': provenance does not match."
    }
}

function Assert-OwnedSavedSearch {
    param($Resource, [string]$ExpectedName)
    $expectedCategory = "MCP Attack Detection Lab [Owner: $OwnerMarker]"
    if ($Resource.name.Split('/')[-1] -ne $ExpectedName -or $Resource.properties.category -ne $expectedCategory) {
        throw "Refusing to modify saved search '$ExpectedName': provenance does not match."
    }
}

function Assert-OwnedWorkbook {
    param($Resource, [string]$ExpectedId)
    if ($Resource.name -ne $ExpectedId -or $Resource.tags.owner -ne $OwnerMarker) {
        throw "Refusing to modify workbook '$ExpectedId': provenance does not match."
    }
}

$account = Invoke-AzJson -Arguments @('account', 'show', '--only-show-errors', '--output', 'json')
$subscriptionId = [string]$account.id
$workspace = Invoke-AzJson -Arguments @(
    'monitor', 'log-analytics', 'workspace', 'show',
    '--resource-group', $ResourceGroup,
    '--workspace-name', $WorkspaceName,
    '--only-show-errors', '--output', 'json'
)
$workspaceId = ([string]$workspace.id).TrimEnd('/')
if (-not $subscriptionId -or -not $workspaceId) {
    throw 'Could not resolve the active subscription and Sentinel workspace.'
}

$baseUri = "$workspaceId/providers/Microsoft.SecurityInsights"
$state = Read-State

if ($Destroy) {
    if (-not $state) {
        throw "Cleanup requires the exact ownership manifest: $StatePath"
    }
    Assert-StateContext -State $state -SubscriptionId $subscriptionId -WorkspaceId $workspaceId

    foreach ($rule in $state.rules) {
        $url = "$baseUri/alertRules/$($rule.id)?api-version=$RuleApiVersion"
        $existing = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', $url, '--only-show-errors', '--output', 'json') -NotFoundIsNull
        if ($existing) {
            Assert-OwnedRule -Resource $existing -ExpectedId $rule.id
            Invoke-AzMutation -Arguments @('rest', '--method', 'delete', '--url', $url, '--only-show-errors', '--output', 'none') -Target $url -Action 'Delete exact owned analytics rule'
        }
    }

    foreach ($search in $state.savedSearches) {
        $encodedName = [uri]::EscapeDataString([string]$search.name)
        $url = "$workspaceId/savedSearches/$encodedName`?api-version=$SavedSearchApiVersion"
        $existing = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', $url, '--only-show-errors', '--output', 'json') -NotFoundIsNull
        if ($existing) {
            Assert-OwnedSavedSearch -Resource $existing -ExpectedName $search.name
            Invoke-AzMutation -Arguments @('rest', '--method', 'delete', '--url', $url, '--only-show-errors', '--output', 'none') -Target $url -Action 'Delete exact owned saved search'
        }
    }

    $workbookUrl = "$($state.workbook.resourceId)?api-version=$WorkbookApiVersion"
    $existingWorkbook = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', $workbookUrl, '--only-show-errors', '--output', 'json') -NotFoundIsNull
    if ($existingWorkbook) {
        Assert-OwnedWorkbook -Resource $existingWorkbook -ExpectedId $state.workbook.id
        Invoke-AzMutation -Arguments @('rest', '--method', 'delete', '--url', $workbookUrl, '--only-show-errors', '--output', 'none') -Target $workbookUrl -Action 'Delete exact owned workbook'
    }

    if ($PSCmdlet.ShouldProcess($StatePath, 'Remove ownership manifest after exact cleanup')) {
        Remove-Item -LiteralPath $StatePath -Force
    }
    if ($WhatIfPreference) {
        Write-Host 'Cleanup preview complete. No manifest or cloud resources were changed.' -ForegroundColor Cyan
        return
    }
    Write-Host 'Exact owned lab resources removed.' -ForegroundColor Green
    return
}

$rulesPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'analytics-rules'
$huntingPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'hunting'
$workbookPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'workbook/mcp-security-posture.json'
$ruleFiles = @(Get-ChildItem -LiteralPath $rulesPath -Filter '*.json' | Sort-Object Name)
$huntingFiles = @(Get-ChildItem -LiteralPath $huntingPath -Filter '*.kql' | Sort-Object Name)
if ($ruleFiles.Count -ne 5 -or $huntingFiles.Count -ne 7 -or -not (Test-Path -LiteralPath $workbookPath)) {
    throw 'Expected five rule definitions, seven hunting queries, and one workbook definition.'
}

$rules = @($ruleFiles | ForEach-Object {
    [ordered]@{
        file = $_.Name
        id = Get-StableGuid "$OwnerMarker|$($workspaceId.ToLowerInvariant())|rule|$($_.BaseName)"
    }
})
$savedSearches = @($huntingFiles | ForEach-Object {
    [ordered]@{
        file = $_.Name
        name = "nine-lives-mcp-$($_.BaseName)"
    }
})
$workbookId = Get-StableGuid "$OwnerMarker|$($workspaceId.ToLowerInvariant())|workbook"
$workbookResourceId = "/subscriptions/$subscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Insights/workbooks/$workbookId"
$desiredState = [ordered]@{
    version = 1
    owner = $OwnerMarker
    subscriptionId = $subscriptionId
    resourceGroup = $ResourceGroup
    workspaceName = $WorkspaceName
    workspaceId = $workspaceId
    rules = $rules
    savedSearches = $savedSearches
    workbook = [ordered]@{
        id = $workbookId
        resourceId = $workbookResourceId
    }
}

if ($state) {
    Assert-StateContext -State $state -SubscriptionId $subscriptionId -WorkspaceId $workspaceId
    if (($state | ConvertTo-Json -Depth 12 -Compress) -ne ($desiredState | ConvertTo-Json -Depth 12 -Compress)) {
        throw 'Ownership manifest does not match the deterministic desired resource set.'
    }
}

foreach ($rule in $rules) {
    $url = "$baseUri/alertRules/$($rule.id)?api-version=$RuleApiVersion"
    $existing = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', $url, '--only-show-errors', '--output', 'json') -NotFoundIsNull
    if ($existing) {
        if (-not $state) {
            throw "Refusing to adopt analytics rule '$($rule.id)' without an ownership manifest."
        }
        Assert-OwnedRule -Resource $existing -ExpectedId $rule.id
    }
}

foreach ($search in $savedSearches) {
    $encodedName = [uri]::EscapeDataString([string]$search.name)
    $url = "$workspaceId/savedSearches/$encodedName`?api-version=$SavedSearchApiVersion"
    $existing = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', $url, '--only-show-errors', '--output', 'json') -NotFoundIsNull
    if ($existing) {
        if (-not $state) {
            throw "Refusing to adopt saved search '$($search.name)' without an ownership manifest."
        }
        Assert-OwnedSavedSearch -Resource $existing -ExpectedName $search.name
    }
}

$workbookUrl = "$workbookResourceId`?api-version=$WorkbookApiVersion"
$existingWorkbook = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', $workbookUrl, '--only-show-errors', '--output', 'json') -NotFoundIsNull
if ($existingWorkbook) {
    if (-not $state) {
        throw "Refusing to adopt workbook '$workbookId' without an ownership manifest."
    }
    Assert-OwnedWorkbook -Resource $existingWorkbook -ExpectedId $workbookId
}

Write-State -State $desiredState

foreach ($rule in $rules) {
    $definition = Get-Content -LiteralPath (Join-Path $rulesPath $rule.file) -Raw | ConvertFrom-Json
    $definition.properties.description = "$($definition.properties.description)`n`n[Owner: $OwnerMarker]"
    $definition.properties.enabled = [bool]$EnableRules
    $url = "$baseUri/alertRules/$($rule.id)?api-version=$RuleApiVersion"
    $bodyJson = $definition | ConvertTo-Json -Depth 30
    Invoke-AzMutation -Arguments @('rest', '--method', 'put', '--url', $url, '--body', '@__BODY_FILE__', '--only-show-errors', '--output', 'none') -Target $url -Action 'Deploy exact owned analytics rule' -JsonBody $bodyJson
}

$savedSearchCategory = "MCP Attack Detection Lab [Owner: $OwnerMarker]"
foreach ($search in $savedSearches) {
    $query = Get-Content -LiteralPath (Join-Path $huntingPath $search.file) -Raw
    $body = [ordered]@{
        properties = [ordered]@{
            category = $savedSearchCategory
            displayName = ([System.IO.Path]::GetFileNameWithoutExtension($search.file) -replace '-', ' ')
            query = $query
            version = 2
        }
    }
    $encodedName = [uri]::EscapeDataString([string]$search.name)
    $url = "$workspaceId/savedSearches/$encodedName`?api-version=$SavedSearchApiVersion"
    $bodyJson = $body | ConvertTo-Json -Depth 10
    Invoke-AzMutation -Arguments @('rest', '--method', 'put', '--url', $url, '--body', '@__BODY_FILE__', '--only-show-errors', '--output', 'none') -Target $url -Action 'Deploy exact owned hunting query' -JsonBody $bodyJson
}

$serializedWorkbook = Get-Content -LiteralPath $workbookPath -Raw
$workbookBody = [ordered]@{
    location = $workspace.location
    kind = 'shared'
    tags = [ordered]@{
        owner = $OwnerMarker
        purpose = 'research-lab'
    }
    properties = [ordered]@{
        displayName = 'MCP Attack Detection - Security Posture'
        serializedData = $serializedWorkbook
        category = 'sentinel'
        sourceId = $workspaceId
    }
}
$workbookBodyJson = $workbookBody | ConvertTo-Json -Depth 15
Invoke-AzMutation -Arguments @('rest', '--method', 'put', '--url', $workbookUrl, '--body', '@__BODY_FILE__', '--only-show-errors', '--output', 'none') -Target $workbookUrl -Action 'Deploy exact owned workbook' -JsonBody $workbookBodyJson

if ($WhatIfPreference) {
    Write-Host 'Preview complete. No manifest or cloud resources were changed.' -ForegroundColor Cyan
    return
}

Write-Host "Deployment complete: $($rules.Count) rules, $($savedSearches.Count) hunting queries, and one workbook." -ForegroundColor Green
if (-not $EnableRules) {
    Write-Host 'Analytics rules were deployed disabled. Review them before rerunning with -EnableRules.' -ForegroundColor Yellow
}
