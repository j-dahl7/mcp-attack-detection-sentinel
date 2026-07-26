#Requires -Version 7.0

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Deploy = Join-Path $Root 'scripts/Deploy-Lab.ps1'
$State = Join-Path $Root '.mcp-attack-detection-state.json'
$global:McpLabMockCalls = [System.Collections.Generic.List[string]]::new()
$global:McpLabForeignCollision = $false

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
        if ($global:McpLabForeignCollision) {
            $global:LASTEXITCODE = 0
            return '{"name":"foreign-resource","properties":{"description":"foreign","category":"foreign"},"tags":{"owner":"foreign"}}'
        }
        $global:LASTEXITCODE = 3
        return 'ResourceNotFound'
    }

    throw "Unexpected mutation or Azure CLI call in safety preview: $($arguments -join ' ')"
}

try {
    Remove-Item -LiteralPath $State -Force -ErrorAction SilentlyContinue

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

    Write-Host 'Deployment WhatIf and collision safety tests passed.' -ForegroundColor Green
}
finally {
    Remove-Item -LiteralPath $State -Force -ErrorAction SilentlyContinue
    Remove-Item -Path Function:\az -Force -ErrorAction SilentlyContinue
    Remove-Variable -Name McpLabMockCalls -Scope Global -ErrorAction SilentlyContinue
    Remove-Variable -Name McpLabForeignCollision -Scope Global -ErrorAction SilentlyContinue
}
