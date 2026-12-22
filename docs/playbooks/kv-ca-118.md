# [KV-CA-118] Azure DevOps Service Connection Token Extracted via Pipeline

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Azure DevOps Service Connection Token Extracted via Pipeline using AzureDevOpsAuditing (MITRE ATT&CK T1552.001), correlating Account (ActorUPN); IP (IpAddress).

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where OperationName has_any ("ServiceConnection", "Authorization") or Area has_any ("ServiceConnection", "DistributedTask")
| where Details has_any ("token", "secret", "service connection", "authorization", "pipeline")
| summarize TimeGenerated = max(TimeGenerated), Events = count(), Projects = dcount(ProjectName) by ActorUPN, IpAddress
| where Events >= 2
| project TimeGenerated, ActorUPN, IpAddress, Events, Projects
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Only approved release pipelines may access production service connections from documented agent IP ranges.

## Analyst Triage Steps
1. Inspect the triggering AzureDevOpsAuditing record(s) and pivot on ActorUPN, IpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting AzureDevOpsAuditing evidence for incident response, and add vetted exclusions only after owner sign-off.
