<p align="center">
  <a href="https://nineliveszerotrust.com/"><img src="https://raw.githubusercontent.com/j-dahl7/j-dahl7/7f740e91fb563554111dc37f13e59f8d0e969581/assets/nine-lives-banner.png" width="100%" alt="Nine Lives, Zero Trust — Curiosity Verified." /></a>
</p>

# MCP Attack Detection — Sentinel Research Lab

[Related reading on Sentinel MCP security](https://nineliveszerotrust.com/blog/sentinel-mcp-server-security/)

Sentinel detection research for **MCP (Model Context Protocol) attack patterns**: unusual identity access after an MCP-related event, configuration writes with MCP naming hints, cross-resource access, and possible post-exploitation behavior. The rules map to the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

> **Publication status:** this repository does not currently have a published Nine Lives companion article and is intentionally not listed in the website's Labs catalog. It remains a standalone research fixture.

The CVE-2026-26118 rule is a behavior-based heuristic informed by the Azure MCP Server SSRF disclosure. It does **not** prove that the CVE was exploited or that a token was stolen. Microsoft describes the issue as SSRF that can let an authorized network attacker elevate privilege; affected package ranges and the vendor advisory are recorded by [NIST NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-26118).

## What Gets Deployed

| Resource | Type | OWASP Agentic |
|----------|------|---------------|
| LAB - MCP SSRF-Informed Identity Access Anomaly (CVE-2026-26118) | Behavioral analytics rule (High) | ASI03 |
| LAB - MCP-Related Azure Configuration Write | Analytics Rule (Medium) | ASI01, ASI04 |
| LAB - MCP Unusual Azure Activity by Caller | Analytics Rule (Medium) | ASI02, ASI03 |
| LAB - Anomalous MCP Tool Invocation Spike | Analytics Rule (Medium) | ASI02 |
| LAB - MCP Identity Post-Exploitation Chain | Analytics Rule (High) | ASI03 |
| MCP Attack Detection — Security Posture | Workbook | All |
| 7 hunting queries | KQL (manual) | ASI01–ASI07 |

## MITRE ATT&CK Coverage

| Technique | ID | Rule / Query |
|---|---|---|
| Valid Accounts: Cloud | T1078.004 | Identity Access Anomaly, Post-Exploitation Chain |
| Adversary-in-the-Middle | T1557 | Context for Inter-Agent Communications hunt; the query itself detects conditional-access gaps, not interception |
| Supply Chain Compromise | T1195.002 | Configuration Write, Supply Chain |
| Data from Cloud Storage | T1530 | Unusual Azure Activity by Caller |
| Unsecured Credentials | T1552 | Unusual Azure Activity by Caller, Post-Exploitation |
| Cloud API | T1059.009 | Invocation Spike, Code Execution |
| Serverless Execution | T1648 | Code Execution |
| Stored Data Manipulation | T1565.001 | Memory & Context Poisoning |

## Quick Start

Review the plan in a disposable research workspace.

```powershell
$scope = @{ResourceGroup="rg-sentinel-lab"; WorkspaceName="law-sentinel-lab"}
./scripts/Deploy-Lab.ps1 @scope -WhatIf
```

Once the scope is approved, deploy disabled rules and check the exact inventory.

```powershell
./scripts/Deploy-Lab.ps1 @scope
./scripts/Test-MCPDetections.ps1 @scope
```

Review the queries, validate table schemas and evaluate expected incident volume.
Only enable the rules after approving incident creation.

```powershell
./scripts/Deploy-Lab.ps1 @scope -EnableRules
```

## Prerequisites

- Azure subscription with Microsoft Sentinel enabled
- Entra ID diagnostic settings: `AuditLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs`
- Azure Activity Log connector enabled in Sentinel
- PowerShell 7.0+ with Azure CLI
- Roles sufficient to manage Sentinel analytics rules, Log Analytics saved searches, and workbooks in the target resource group. Use the narrowest tenant-specific role assignments that satisfy those operations.

## Safety and ownership model

- All rule and workbook IDs are deterministic and scoped to the exact workspace.
- Deployment writes a local `.mcp-attack-detection-state.json` manifest before the first cloud mutation. Secure the checkout first. Unix sets mode 0600 before writing the contents. Windows inherits directory permissions.
- Existing resources are preflighted before any write. The script refuses same-ID resources without the expected provenance and never adopts them without its manifest.
- The JSON files default to disabled. Analytics rules are deployed disabled unless `-EnableRules` is explicitly supplied.
- `-WhatIf` performs the same reads and collision checks with zero writes.
- Cleanup preflights all 13 manifest targets before asking to delete any of them.
  Each existing target gets a second ownership check after confirmation. A
  conflicting resource or unreadable response stops cleanup. The manifest
  remains until all targets have been checked for absence. Review partial
  results before retrying.
- Deployments made with an older version of this repository are not automatically adopted or deleted. Inventory those resources manually before using this version.

## Data Sources

| Table | Purpose |
|-------|---------|
| `AADManagedIdentitySignInLogs` | Research unusual MCP-named managed-identity access patterns |
| `AADServicePrincipalSignInLogs` | Monitor MCP service principal authentication patterns |
| `AzureActivity` | Track MCP resource operations, deployments, configuration changes |

## Cleanup

Preview the exact scope with the same workspace parameters.

```powershell
./scripts/Deploy-Lab.ps1 @scope -Destroy -WhatIf
```

After approval, run the separate removal command.

```powershell
./scripts/Deploy-Lab.ps1 @scope -Destroy
```

Declining a prerequisite stops the run. The manifest is retained until all 13 resources return explicit ResourceNotFound responses on read-back. Review partial results and rerun the preview if necessary.

## Evidence boundary

The service principal rule and managed identity workbook table count successful sign-ins. Each compares the last 24 hours with the preceding 13 days by stable ID. The workbook table uses this fixed window independently of the picker. Sign-ins do not establish which operations took place. The Azure Activity rule uses caller and operation text as clues. Confirm identity and data access from independent audit evidence.

These queries are research starting points. They rely on naming heuristics and on tenant-specific Entra and Azure Activity schemas. Validate table availability, field names, baselines, allowlists, query cost, and false-positive behavior in a non-production workspace before enabling them. They provide suspicious-behavior evidence, not exploit attribution.

## References

- [CVE-2026-26118 — Microsoft vendor advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-26118)
- [CVE-2026-26118 — NIST NVD record and affected versions](https://nvd.nist.gov/vuln/detail/CVE-2026-26118)
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)

## License

MIT
