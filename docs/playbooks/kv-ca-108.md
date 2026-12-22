# [KV-CA-108] CI/CD Pipeline Modified to Export Secret Variable Groups

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for CI/CD Pipeline Modified to Export Secret Variable Groups using AzureDevOpsAuditing (MITRE ATT&CK T1552.001), correlating Account (ActorUPN); IP (IpAddress).

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where Area =~ "Library" or OperationName has_any ("Library", "VariableGroup")
| where Details has_any ("secret", "variable", "export", "pipeline") or OperationName has_any ("Library", "VariableGroup")
| project TimeGenerated, ActorUPN, IpAddress, ProjectName, Area, OperationName, Details
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** CI/CD templates that legitimately read variable groups from pipelines require an approved service connection and project allow-list.

## Analyst Triage Steps
1. Inspect the triggering AzureDevOpsAuditing record(s) and pivot on ActorUPN, IpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting AzureDevOpsAuditing evidence for incident response, and add vetted exclusions only after owner sign-off.
