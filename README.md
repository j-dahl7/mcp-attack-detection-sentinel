# MCP Attack Detection — Sentinel Lab

Sentinel detection lab for **MCP (Model Context Protocol) attack chains**: SSRF token theft ([CVE-2026-26118](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-26118)), tool poisoning, cross-server data exfiltration, and identity post-exploitation. Maps detections to the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

**Related article:** [Sentinel MCP Server: Securing Your SOC's New AI Attack Surface](https://nineliveszerotrust.com/blog/sentinel-mcp-server-security/)

## Verification status

**Last reviewed: 2026-07-10 — statically verified; Azure deployment not re-run.** All JSON files parse, PowerShell scripts parse under PowerShell 7.3+, the seven saved-search aliases are Azure-safe, resource identifiers are deterministic for idempotent redeployment, and the workbook/rule/query references were cross-checked. KQL execution and live Defender/Sentinel deployment still require the tables and permissions in your tenant; the review does not claim a live production validation.

## What Gets Deployed

| Resource | Type | OWASP Agentic |
|----------|------|---------------|
| LAB - MCP Server SSRF Token Theft (CVE-2026-26118) | Analytics Rule (High) | ASI03 |
| LAB - MCP Tool Definition Mutation (Rug Pull Detection) | Analytics Rule (High) | ASI01, ASI04 |
| LAB - MCP Cross-Server Data Exfiltration Pattern | Analytics Rule (Medium) | ASI02, ASI03 |
| LAB - Anomalous MCP Tool Invocation Spike | Analytics Rule (Medium) | ASI02 |
| LAB - MCP Identity Post-Exploitation Chain | Analytics Rule (High) | ASI03 |
| MCP Attack Detection — Security Posture | Workbook | All |
| 7 hunting queries | KQL (manual) | ASI01–ASI07 |

## MITRE ATT&CK Coverage

| Technique | ID | Rule / Query |
|---|---|---|
| Application Access Token | T1550.001 | SSRF Token Theft |
| Adversary-in-the-Middle | T1557 | SSRF Token Theft, Inter-Agent Comms |
| Supply Chain Compromise | T1195.002 | Tool Definition Mutation, Supply Chain |
| Data from Cloud Storage | T1530 | Cross-Server Exfiltration |
| Unsecured Credentials | T1552 | Cross-Server Exfiltration, Post-Exploitation |
| Cloud API | T1059.009 | Invocation Spike, Code Execution |
| Valid Accounts: Cloud | T1078.004 | Post-Exploitation Chain |
| Serverless Execution | T1648 | Code Execution |
| Stored Data Manipulation | T1565.001 | Memory & Context Poisoning |

## Quick Start

```powershell
# Deploy analytics rules + hunting queries + workbook
./scripts/Deploy-Lab.ps1 `
    -ResourceGroup "rg-sentinel-lab" `
    -WorkspaceName "law-sentinel-lab"

# Validate deployment
./scripts/Test-MCPDetections.ps1 `
    -ResourceGroup "rg-sentinel-lab" `
    -WorkspaceName "law-sentinel-lab"
```

## Prerequisites

- Azure subscription with Microsoft Sentinel enabled
- Entra ID diagnostic settings: `AuditLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs`
- Azure Activity Log connector enabled in Sentinel
- PowerShell 7.3+ with Azure CLI and the Sentinel extension: `az extension add --name sentinel`
- Deployment identity authenticated with `az login`
- **Microsoft Sentinel Contributor** on the Sentinel resource group for analytics content
- **Log Analytics Contributor** on the workspace for saved searches, plus **Workbook Contributor** on the resource group for the workbook

The deploy script is a high-impact PowerShell operation and asks for confirmation. Review the target subscription, resource group, and workspace printed by the script before approving. Use `-WhatIf` to preview the single scoped operation without writing resources. For an intentional noninteractive lab deployment, add `-Confirm:$false`.

## Data Sources

| Table | Purpose |
|-------|---------|
| `AADManagedIdentitySignInLogs` | Detect MCP managed identity token acquisitions (CVE-2026-26118) |
| `AADServicePrincipalSignInLogs` | Monitor MCP service principal authentication patterns |
| `AzureActivity` | Track MCP resource operations, deployments, configuration changes |

These detections are hypotheses driven by naming and activity patterns. They do not inspect MCP protocol traffic, prove SSRF exploitation, or replace effective-RBAC review. Tune `mcp_keywords`, thresholds, and baselines to your own naming conventions before enabling this content in a production SOC.

## Cost and operational impact

The repository creates Sentinel analytics rules, Log Analytics saved searches, and a shared workbook; it does not create a workspace. Query execution, data retention, Sentinel ingestion, and incidents produced by enabled rules can incur charges under the target workspace's plan. Deploy into a lab workspace first. The rules are prefixed `LAB -` but are enabled after deployment and can create incidents when their KQL matches.

## Cleanup

```powershell
./scripts/Deploy-Lab.ps1 `
    -ResourceGroup "rg-sentinel-lab" `
    -WorkspaceName "law-sentinel-lab" `
    -Destroy
```

Cleanup removes only the exact analytics-rule IDs/display names, saved-search names/category, deterministic workbook ID, and legacy random workbook prefix created by this lab. It does not delete the workspace, source data, connectors, unrelated content, or incidents already created from earlier rule matches.

## Troubleshooting

- `az sentinel` is unknown: install or update the extension with `az extension add --name sentinel --upgrade`.
- A rule fails validation: confirm the required table is present and that its schema matches the query; diagnostic-table enablement and ingestion can lag.
- A workbook deploy fails: verify **Workbook Contributor** at the containing resource group and that the selected Azure region supports shared workbooks.
- Re-running the deployment updates the same deterministic lab resources instead of creating duplicates. On the first upgraded run, each deterministic rule is created before exact-display-name legacy duplicates are removed, and old `mcp-security-posture-*` random-name workbooks are migrated away.

## References

- [CVE-2026-26118 — Azure MCP Server SSRF (Tenable)](https://www.tenable.com/blog/microsofts-march-2026-patch-tuesday-addresses-83-cves-cve-2026-21262-cve-2026-26127)
- [CVE-2026-26118 — Cisco Talos Analysis](https://blog.talosintelligence.com/microsoft-patch-tuesday-march-2026/)
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [MCP Tool Poisoning — Invariant Labs](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)
- [MCP vs A2A Attack Surface — SnailSploit](https://snailsploit.com/ai-security/mcp-vs-a2a-attack-surface/)
- [MCP Security Guide — Real CVEs](https://www.heyuan110.com/posts/ai/2026-02-23-mcp-security-guide/)
- [Tool Poisoning Detection — Snyk Labs](https://labs.snyk.io/resources/detect-tool-poisoning-mcp-server-security/)
- [MCP Tools: Attack Vectors — Elastic Security Labs](https://www.elastic.co/security-labs/mcp-tools-attack-defense-recommendations)

## License

MIT
