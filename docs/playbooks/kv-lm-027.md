# [KV-LM-027] Single User Pivoting Across Multiple VMs via Bastion

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for Single User Pivoting Across Multiple VMs via Bastion using MicrosoftAzureBastionAuditLogs (MITRE ATT&CK T1021.001), correlating Account (UserEmail); IP (ClientIpAddress).

## Required Telemetry
- **Connectors:** Azure Bastion
- **Tables:** `MicrosoftAzureBastionAuditLogs`
- **Entity mappings:** Account:FullName -> `UserEmail`, IP:Address -> `ClientIpAddress`

## Detection Query (KQL)
```kql
MicrosoftAzureBastionAuditLogs
| where TimeGenerated > ago(1h)
| summarize TimeGenerated = max(TimeGenerated), VMs = dcount(TargetResourceId), VmList = make_set(TargetResourceId, 5), Sessions = count() by UserEmail, ClientIpAddress
| where VMs >= 3
| project TimeGenerated, UserEmail, ClientIpAddress, VMs, Sessions, VmList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved operations staff who routinely manage multiple VMs through Bastion need a documented exception.

## Analyst Triage Steps
1. Inspect the triggering MicrosoftAzureBastionAuditLogs record(s) and pivot on UserEmail, ClientIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting MicrosoftAzureBastionAuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
