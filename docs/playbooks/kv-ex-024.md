# [KV-EX-024] Private Organization Repository Changed to Public

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1213.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Scheduled Exfiltration detection for Private Organization Repository Changed to Public using AzureDevOpsAuditing (MITRE ATT&CK T1213.003), correlating Account (ActorUPN); IP (IpAddress).

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where OperationName has_any ("Visibility", "Repository", "Repo", "Public")
| where Details has_any ("visibility", "public", "Public", "changed to public")
| project TimeGenerated, ActorUPN, IpAddress, ProjectName, OperationName, Details
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Repository visibility changes require organization-owner approval and are prohibited for production source without review.

## Analyst Triage Steps
1. Inspect the triggering AzureDevOpsAuditing record(s) and pivot on ActorUPN, IpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting AzureDevOpsAuditing evidence for incident response, and add vetted exclusions only after owner sign-off.
