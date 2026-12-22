# [KV-EX-025] Single Account Cloning Unusual Number of Git Repositories

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1213.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for Single Account Cloning Unusual Number of Git Repositories using AzureDevOpsAuditing (MITRE ATT&CK T1213.003), correlating Account (ActorUPN); IP (IpAddress).

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where OperationName has_any ("Clone", "Git", "Repository") or Details has_any ("clone", "Clone", "fetch")
| summarize TimeGenerated = max(TimeGenerated), Clones = count(), Projects = dcount(ProjectName), Operations = dcount(OperationName) by ActorUPN, IpAddress
| where Clones >= 15
| project TimeGenerated, ActorUPN, IpAddress, Clones, Projects, Operations
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved migration accounts and build mirrors should be allow-listed by account and agent IP.

## Analyst Triage Steps
1. Inspect the triggering AzureDevOpsAuditing record(s) and pivot on ActorUPN, IpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting AzureDevOpsAuditing evidence for incident response, and add vetted exclusions only after owner sign-off.
