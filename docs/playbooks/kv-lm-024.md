# [KV-LM-024] Unauthorized Intune PowerShell Script Deployed Broadly

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1072
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for Unauthorized Intune PowerShell Script Deployed Broadly using IntuneAuditLogs (MITRE ATT&CK T1072), correlating Account (Actor).

## Required Telemetry
- **Connectors:** Microsoft Sentinel
- **Tables:** `IntuneAuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`

## Detection Query (KQL)
```kql
IntuneAuditLogs
| where TimeGenerated > ago(1h)
| where OperationName has_any ("Script", "PowerShell", "RunScript", "DeviceShellScript", "DeviceRunScript")
| where tostring(Properties) has_any ("powershell", "script", "scriptBody", "runScript", "PowerShell")
| extend Actor = tostring(Identity)
| project TimeGenerated, Actor, OperationName, ResultType, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Intune script deployments must be approved by endpoint engineering and scoped to a documented device group.

## Analyst Triage Steps
1. Inspect the triggering IntuneAuditLogs record(s) and pivot on Actor to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting IntuneAuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
