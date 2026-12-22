# [KV-LM-024] Unauthorized Intune PowerShell Script Deployed Broadly

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1072
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Unauthorized Intune PowerShell Script Deployed Broadly. Analyzes IntuneAuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Collect the process tree, command line, and signed parent for the unauthorized intune powershell script deployed broadly alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unauthorized intune powershell script deployed broadly event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unauthorized intune powershell script deployed broadly, then rotate credentials used on the host.
