# [KV-LM-026] Azure VM Serial Console Accessed by Unusual Principal

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.007
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for Azure VM Serial Console Accessed by Unusual Principal using AzureActivity (MITRE ATT&CK T1021.007), correlating Account (Caller); IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.COMPUTE/VIRTUALMACHINES/SERIALCONSOLE/ACTION", "MICROSOFT.SERIALCONSOLE/CONSOLE/ACTION", "MICROSOFT.SERIALCONSOLE/CONNECT/ACTION")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Serial console access must be limited to break-glass administrators and recorded in the incident or change ticket.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
