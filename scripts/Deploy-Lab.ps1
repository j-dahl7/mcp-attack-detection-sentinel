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

    try { $output = & az @Arguments 2>&1 }
    catch { throw 'Azure CLI read failed. Verify the active context and permissions.' }
    $exitCode = $LASTEXITCODE
    $text = ($output | Out-String).Trim()
    if ($exitCode -ne 0) {
        if ($NotFoundIsNull) {
            if ($text -match '^(?:ERROR:\s*)?(?:ResourceNotFound$|\(ResourceNotFound\)(?:\s|$))') { return $null }
            if ($text -match '(?s)^(?:ERROR:\s*)?Not Found\((?<json>\{.*\})\)$') {
                try {
                    $code = ($Matches.json | ConvertFrom-Json -ErrorAction Stop).error.code
                    if ($code -is [string] -and $code -eq 'ResourceNotFound') { return $null }
                } catch { }
            }
        }
        throw "Azure CLI read failed (exit $exitCode). No response body was logged."
    }

    try { $response = $text | ConvertFrom-Json -NoEnumerate -ErrorAction Stop }
    catch { throw 'Azure CLI returned invalid JSON.' }
    if ($response -isnot [pscustomobject]) { throw 'Azure CLI returned an incomplete read response.' }
    return $response
}

function Invoke-AzMutation {
    param(
        [Parameter(Mandatory)]
        [string[]]$Arguments,

        [Parameter(Mandatory)]
        [string]$Target,

        [Parameter(Mandatory)]
        [string]$Action,

        [string]$JsonBody,

        [object]$CleanupTarget
    )

    if (-not $PSCmdlet.ShouldProcess($Target, $Action)) {
        if ($WhatIfPreference) { return }
        throw 'Mutation declined. Stopping and retaining ownership state.'
    }

    $bodyPath = $null
    try {
        $effectiveArguments = $Arguments
        if ($PSBoundParameters.ContainsKey('JsonBody')) {
            $bodyPath = [System.IO.Path]::GetTempFileName()
            $JsonBody | Set-Content -LiteralPath $bodyPath -Encoding utf8NoBOM -Confirm:$false
            $effectiveArguments = @($Arguments | ForEach-Object {
                if ($_ -eq '@__BODY_FILE__') { "@$bodyPath" } else { $_ }
            })
        }

        if ($CleanupTarget) {
            Assert-DesiredManifest (Read-State) $desiredState
            if (-not (Test-CleanupTarget $CleanupTarget)) {
                throw 'Cleanup target disappeared after review. Recheck the inventory.'
            }
        }
        try { $null = & az @effectiveArguments 2>&1 }
        catch { throw 'Azure CLI mutation failed. Verify the target before retrying.' }
        if ($LASTEXITCODE -ne 0) {
            throw "Azure CLI mutation failed (exit $LASTEXITCODE). Verify the target before retrying."
        }
    }
    finally {
        if ($bodyPath -and (Test-Path -LiteralPath $bodyPath)) {
            Remove-Item -LiteralPath $bodyPath -Force -Confirm:$false
        }
    }
}

. (Join-Path $PSScriptRoot 'LabManifest.ps1')

function Read-State {
    if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) {
        return $null
    }
    try {
        $manifest = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json -NoEnumerate
        if ($manifest -isnot [pscustomobject]) { throw 'Expected a manifest object.' }
        return $manifest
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
        if ($WhatIfPreference) { return }
        throw 'Ownership manifest write declined. Stopping before cloud changes.'
    }

    $temporary = "$StatePath.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        $stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $stream.Dispose()
        if (-not $IsWindows) {
            & chmod 600 -- $temporary
            if ($LASTEXITCODE -ne 0) {
                throw 'Could not set owner-only permissions on the ownership manifest.'
            }
        }
        $State | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $temporary -Encoding utf8NoBOM -Confirm:$false
        [IO.File]::Move($temporary, $StatePath, $false)
    }
    finally {
        if (Test-Path -LiteralPath $temporary) {
            Remove-Item -LiteralPath $temporary -Force -Confirm:$false
        }
    }
}

function Assert-OwnedRule {
    param($Resource, [string]$ExpectedId)
    if ($Resource.name -isnot [string] -or $Resource.name -ne $ExpectedId -or
        $Resource.properties.description -isnot [string] -or $Resource.properties.description -notmatch [regex]::Escape("[Owner: $OwnerMarker]")) {
        throw "Refusing to modify analytics rule '$ExpectedId': provenance does not match."
    }
}

function Assert-OwnedSavedSearch {
    param($Resource, [string]$ExpectedName)
    $expectedCategory = "MCP Attack Detection Lab [Owner: $OwnerMarker]"
    if ($Resource.name -isnot [string] -or $Resource.name.Split('/')[-1] -ne $ExpectedName -or
        $Resource.properties.category -isnot [string] -or $Resource.properties.category -ne $expectedCategory) {
        throw "Refusing to modify saved search '$ExpectedName': provenance does not match."
    }
}

function Assert-OwnedWorkbook {
    param($Resource, [string]$ExpectedId)
    if ($Resource.name -isnot [string] -or $Resource.name -ne $ExpectedId -or
        $Resource.tags.owner -isnot [string] -or $Resource.tags.owner -ne $OwnerMarker) {
        throw "Refusing to modify workbook '$ExpectedId': provenance does not match."
    }
}

function Test-CleanupTarget {
    param([Parameter(Mandatory)]$Target)
    $resource = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', $Target.Url, '--only-show-errors', '--output', 'json') -NotFoundIsNull
    if ($null -eq $resource) { return $false }
    switch ($Target.Kind) {
        'analytics rule' { Assert-OwnedRule $resource $Target.Name }
        'saved search'   { Assert-OwnedSavedSearch $resource $Target.Name }
        'workbook'       { Assert-OwnedWorkbook $resource $Target.Name }
        default          { throw 'Unknown cleanup target.' }
    }
    return $true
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
$desiredState = Get-DesiredManifest $subscriptionId $ResourceGroup $WorkspaceName $workspaceId
if ($state) {
    Assert-StateContext -State $state -SubscriptionId $subscriptionId -WorkspaceId $workspaceId
    Assert-DesiredManifest $state $desiredState
}

if ($Destroy) {
    if (-not $state) {
        throw "Cleanup requires the exact ownership manifest: $StatePath"
    }
    $targets = [System.Collections.Generic.List[object]]::new()
    foreach ($rule in $state.rules) {
        $targets.Add(@{ Kind='analytics rule'; Name=$rule.id
            Url="$baseUri/alertRules/$($rule.id)?api-version=$RuleApiVersion" })
    }
    foreach ($search in $state.savedSearches) {
        $encodedName = [uri]::EscapeDataString([string]$search.name)
        $targets.Add(@{ Kind='saved search'; Name=$search.name
            Url="$workspaceId/savedSearches/$encodedName`?api-version=$SavedSearchApiVersion" })
    }
    $targets.Add(@{ Kind='workbook'; Name=$state.workbook.id
        Url="$($state.workbook.resourceId)?api-version=$WorkbookApiVersion" })

    # Materialize the entire read-only inventory before prompting for any delete.
    $owned = @($targets | Where-Object { Test-CleanupTarget $_ })
    foreach ($target in $owned) {
        Invoke-AzMutation -Arguments @('rest', '--method', 'delete', '--url', $target.Url, '--only-show-errors', '--output', 'none') `
            -Target $target.Url -Action "Delete exact owned $($target.Kind)" -CleanupTarget $target
    }

    if ($WhatIfPreference) {
        Write-Host 'Cleanup preview complete. No manifest or cloud resources were changed.' -ForegroundColor Cyan
        return
    }
    foreach ($target in $targets) {
        $remaining = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', $target.Url, '--only-show-errors', '--output', 'json') -NotFoundIsNull
        if ($null -ne $remaining) { throw 'Deletion unconfirmed. Ownership manifest retained.' }
    }
    if (-not $PSCmdlet.ShouldProcess($StatePath, 'Remove ownership manifest after exact cleanup')) {
        throw 'Manifest removal declined. Ownership manifest retained.'
    }
    Assert-DesiredManifest (Read-State) $desiredState
    Remove-Item -LiteralPath $StatePath -Force -Confirm:$false
    Write-Host 'Exact owned lab resources removed.' -ForegroundColor Green
    return
}

$rulesPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'analytics-rules'
$huntingPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'hunting'
$workbookPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'workbook/mcp-security-posture.json'
$rules = $desiredState.rules
$savedSearches = $desiredState.savedSearches
$workbookId = $desiredState.workbook.id
$workbookResourceId = $desiredState.workbook.resourceId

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

if (-not $state) { Write-State -State $desiredState }
if (-not $WhatIfPreference) { Assert-DesiredManifest (Read-State) $desiredState }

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
