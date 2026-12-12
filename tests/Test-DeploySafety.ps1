#Requires -Version 7.0

$ErrorActionPreference = 'Stop'
$SourceRoot = Split-Path -Parent $PSScriptRoot
$Fixture = $null
$global:McpCleanupCase = ''
$global:McpLabMockCalls = [System.Collections.Generic.List[string]]::new()
$global:McpLabForeignCollision = $false
$global:McpLabReadCount = 0
$global:McpLabDelayedReadback = $false

function global:az {
    $arguments = @($args | ForEach-Object { [string]$_ })
    $global:McpLabMockCalls.Add(($arguments -join ' '))

    if ($arguments[0] -eq 'account' -and $arguments[1] -eq 'show') {
        $global:LASTEXITCODE = 0
        return '{"id":"00000000-0000-0000-0000-000000000001","name":"Safety Test"}'
    }
    if ($arguments[0] -eq 'monitor' -and $arguments[1] -eq 'log-analytics') {
        $global:LASTEXITCODE = 0
        return '{"id":"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-test/providers/Microsoft.OperationalInsights/workspaces/law-test","location":"eastus"}'
    }
    if ($arguments[0] -eq 'rest' -and $arguments[2] -eq 'get') {
        $global:McpLabReadCount++
        if ($global:McpCleanupCase) {
            $global:LASTEXITCODE = 0
            if ($global:McpCleanupCase -eq 'denied') {
                $global:LASTEXITCODE = 1
                return 'Forbidden: ResourceNotFound private-test-detail'
            }
            if ($global:McpLabReadCount -eq 1 -or ($global:McpCleanupCase -eq 'owned' -and $global:McpLabReadCount -eq 14)) {
                $id = ($arguments[4] -split '[?]')[0].Split('/')[-1]
                return (@{name=$id;properties=@{description="[Owner: $OwnerMarker]"}} | ConvertTo-Json)
            }
            if (($global:McpLabReadCount -eq 13 -and $global:McpCleanupCase -eq 'foreign-workbook') -or
                ($global:McpLabReadCount -eq 14 -and $global:McpCleanupCase -eq 'drift')) {
                return '{"name":"foreign","tags":{"owner":"changed"}}'
            }
        }
        if ($global:McpLabDelayedReadback -and $global:McpLabReadCount -gt 13) {
            $global:LASTEXITCODE = 0
            return '{"name":"pending"}'
        }
        if ($global:McpLabForeignCollision) {
            $global:LASTEXITCODE = 0
            return '{"name":"foreign-resource","properties":{"description":"foreign","category":"foreign"},"tags":{"owner":"foreign"}}'
        }
        $global:LASTEXITCODE = 3
        return 'ResourceNotFound'
    }

    if ($arguments[2] -eq 'delete' -and $global:McpCleanupCase -eq 'owned' -and $global:McpLabReadCount -eq 14) {
        $global:LASTEXITCODE = 0
        return
    }
    throw "Unexpected mutation or Azure CLI call in safety preview: $($arguments -join ' ')"
}

try {
    # Deploy-Lab resolves the manifest relative to its own script directory.
    # Stage only the preview inputs. Never copy or clear the checkout's state.
    $Fixture = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ('mcp-safety-' + [guid]::NewGuid().ToString('N')))
    $Root = $Fixture.FullName
    foreach ($folder in 'scripts', 'analytics-rules', 'hunting', 'workbook') {
        $null = New-Item -ItemType Directory -Path (Join-Path $Root $folder)
    }
    $Deploy = Join-Path $Root 'scripts/Deploy-Lab.ps1'
    $State = Join-Path $Root '.mcp-attack-detection-state.json'
    Copy-Item -LiteralPath (Join-Path $SourceRoot 'scripts/LabManifest.ps1') -Destination (Join-Path $Root 'scripts')
    Copy-Item -LiteralPath (Join-Path $SourceRoot 'scripts/Deploy-Lab.ps1') -Destination $Deploy
    Copy-Item -LiteralPath (Join-Path $SourceRoot 'workbook/mcp-security-posture.json') -Destination (Join-Path $Root 'workbook')
    Get-ChildItem -LiteralPath (Join-Path $SourceRoot 'analytics-rules') -File -Filter '*.json' |
        Copy-Item -Destination (Join-Path $Root 'analytics-rules')
    Get-ChildItem -LiteralPath (Join-Path $SourceRoot 'hunting') -File -Filter '*.kql' |
        Copy-Item -Destination (Join-Path $Root 'hunting')

    try {
        & $Deploy -ResourceGroup 'rg-test' -WorkspaceName 'law-test' -WhatIf
    }
    catch {
        Write-Host "Mock calls before failure: $($global:McpLabMockCalls -join ' | ')" -ForegroundColor Red
        throw
    }
    if (Test-Path -LiteralPath $State) {
        throw 'WhatIf created an ownership manifest.'
    }
    if ($global:McpLabMockCalls | Where-Object { $_ -match '--method (put|delete|patch|post)' }) {
        throw 'WhatIf attempted an Azure mutation.'
    }

    $global:McpLabForeignCollision = $true
    $collisionRejected = $false
    try {
        & $Deploy -ResourceGroup 'rg-test' -WorkspaceName 'law-test' -WhatIf
    }
    catch {
        if ($_.Exception.Message -match 'Refusing to adopt') {
            $collisionRejected = $true
        }
        else {
            throw
        }
    }
    if (-not $collisionRejected) {
        throw 'Foreign deterministic-ID collision was not rejected.'
    }
    if (Test-Path -LiteralPath $State) {
        throw 'Collision preflight created an ownership manifest.'
    }

    $global:McpLabForeignCollision = $false
    $OwnerMarker = 'nine-lives-mcp-attack-detection-v1'
    . (Join-Path $Root 'scripts/LabManifest.ps1')
    $sub = '00000000-0000-0000-0000-000000000001'
    $workspace = "/subscriptions/$sub/resourceGroups/rg-test/providers/Microsoft.OperationalInsights/workspaces/law-test"
    $manifest = Get-DesiredManifest $sub 'rg-test' 'law-test' $workspace
    $manifest | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $State
    $before = (Get-FileHash -LiteralPath $State).Hash
    & $Deploy -ResourceGroup 'rg-test' -WorkspaceName 'law-test' -Destroy -WhatIf
    if ((Get-FileHash -LiteralPath $State).Hash -ne $before) { throw 'Preview changed fixture state.' }
    $global:McpLabReadCount = 0
    foreach ($case in 'foreign-workbook','drift','denied') {
        $global:McpLabReadCount = 0
        $global:McpCleanupCase = $case
        $message = ''
        try { & $Deploy -ResourceGroup 'rg-test' -WorkspaceName 'law-test' -Destroy -Confirm:$false }
        catch { $message = $_.Exception.Message }
        $expected = if ($case -eq 'denied') { 'Azure CLI read failed' } else { 'provenance does not match' }
        if ($message -notmatch $expected -or $message -match 'private-test-detail' -or
            ($global:McpLabMockCalls | Where-Object { $_ -match '--method delete' }) -or
            (Get-FileHash -LiteralPath $State).Hash -ne $before) {
            throw "Unsafe cleanup for $case."
        }
    }
    $global:McpCleanupCase = ''
    $global:McpLabReadCount = 0
    $global:McpLabDelayedReadback = $true
    $blocked = $false
    try { & $Deploy -ResourceGroup 'rg-test' -WorkspaceName 'law-test' -Destroy -Confirm:$false }
    catch { $blocked = $_.Exception.Message -match 'Deletion unconfirmed' }
    if (-not $blocked -or (Get-FileHash -LiteralPath $State).Hash -ne $before) { throw 'Pending deletion lost state.' }
    $global:McpLabDelayedReadback = $false
    $global:McpLabReadCount = 0
    & $Deploy -ResourceGroup 'rg-test' -WorkspaceName 'law-test' -Destroy -Confirm:$false
    if ((Test-Path -LiteralPath $State) -or $global:McpLabReadCount -ne 26) { throw 'Expected two complete inventories.' }
    $manifest | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $State
    $global:McpCleanupCase = 'owned'
    $global:McpLabReadCount = 0
    & $Deploy -ResourceGroup 'rg-test' -WorkspaceName 'law-test' -Destroy -Confirm:$false
    if ((Test-Path -LiteralPath $State) -or $global:McpLabReadCount -ne 27 -or
        @($global:McpLabMockCalls | Where-Object { $_ -match '--method delete' }).Count -ne 1) {
        throw 'Expected two inventories and one final ownership check before a single deletion.'
    }
    $global:McpCleanupCase = ''
    foreach ($case in 'duplicate','workbook') {
        $bad = $manifest | ConvertTo-Json -Depth 12 | ConvertFrom-Json
        if ($case -eq 'duplicate') { $bad.rules[1].id = $bad.rules[0].id }
        else { $bad.workbook.resourceId += '-other' }
        $bad | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $State
        $before = (Get-FileHash -LiteralPath $State).Hash
        $blocked = $false
        try { & $Deploy -ResourceGroup 'rg-test' -WorkspaceName 'law-test' -Destroy -Confirm:$false }
        catch { $blocked = $_.Exception.Message -match 'deterministic' }
        if (-not $blocked -or (Get-FileHash -LiteralPath $State).Hash -ne $before) { throw "Unsafe $case handling." }
    }

    Write-Host 'Deployment WhatIf and collision safety tests passed.' -ForegroundColor Green
}
finally {
    if ($null -ne $Fixture) {
        $resolved = (Resolve-Path -LiteralPath $Fixture.FullName).Path
        if ((Split-Path -Parent $resolved) -ne [IO.Path]::GetTempPath().TrimEnd([IO.Path]::DirectorySeparatorChar) -or
            (Split-Path -Leaf $resolved) -notmatch '^mcp-safety-[0-9a-f]{32}$') { throw 'Unexpected fixture path.' }
        Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Continue
    }
    Remove-Item -Path Function:\az -Force -ErrorAction SilentlyContinue
    Remove-Variable -Name McpLabMockCalls,McpCleanupCase -Scope Global -ErrorAction SilentlyContinue
    Remove-Variable -Name McpLabForeignCollision,McpLabDelayedReadback,McpLabReadCount -Scope Global -ErrorAction SilentlyContinue
}
