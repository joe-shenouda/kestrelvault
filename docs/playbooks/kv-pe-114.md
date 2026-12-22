# [KV-PE-114] Long-Lived Personal Access Token Created in Azure DevOps

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1550.001, T1528, T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Long-Lived Personal Access Token Created in Azure DevOps using AzureDevOpsAuditing (MITRE ATT&CK T1550.001, T1528, T1098.001), correlating Account (ActorUPN); IP (IpAddress).

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where OperationName has_any ("PersonalAccessToken", "PAT", "SshKey", "SSH key", "Token") or Area has_any ("Token", "Authentication", "SSH")
| where Details has_any ("pat", "token", "expiration", "lifetime", "ssh", "key")
| project TimeGenerated, ActorUPN, IpAddress, ProjectName, OperationName, Details
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Long-lived PATs are prohibited; service accounts must use short-lived tokens or workload identity federation.

## Analyst Triage Steps
1. Inspect the triggering AzureDevOpsAuditing record(s) and pivot on ActorUPN, IpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AzureDevOpsAuditing evidence for incident response, and add vetted exclusions only after owner sign-off.
