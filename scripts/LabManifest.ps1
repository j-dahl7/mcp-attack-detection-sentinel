function Get-StableGuid {
    param([Parameter(Mandatory)][string]$Value)

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Value))[0..15]
    }
    finally { $sha.Dispose() }
    $bytes[6] = ($bytes[6] -band 0x0f) -bor 0x50
    $bytes[8] = ($bytes[8] -band 0x3f) -bor 0x80
    return ([guid]::new([byte[]]$bytes)).ToString()
}

function Get-DesiredManifest {
    param([string]$SubscriptionId, [string]$ResourceGroup, [string]$WorkspaceName, [string]$WorkspaceId)
    $expected = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName"
    if (-not $SubscriptionId -or $WorkspaceId -ne $expected) { throw 'Unexpected workspace identity.' }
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
    if (@($rules.id | Sort-Object -Unique).Count -ne 5 -or
        @($savedSearches.name | Sort-Object -Unique).Count -ne 7) {
        throw 'Duplicate lab resource identifiers.'
    }
    return $desiredState
}

function Assert-DesiredManifest {
    param($State, $DesiredState)
    if (($State | ConvertTo-Json -Depth 12 -Compress) -cne ($DesiredState | ConvertTo-Json -Depth 12 -Compress)) {
        throw 'Ownership manifest does not match the deterministic desired resource set.'
    }
}
