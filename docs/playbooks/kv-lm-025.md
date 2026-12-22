# [KV-LM-025] Single Caller Executing VM RunCommand Across Multiple VMs

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for Single Caller Executing VM RunCommand Across Multiple VMs using AzureActivity (MITRE ATT&CK T1059), correlating Account (Caller); IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION", "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMANDS/WRITE")
| summarize TimeGenerated = max(TimeGenerated), VMs = dcount(Resource), Operations = count(), VmList = make_set(Resource, 5) by Caller, CallerIpAddress
| where VMs >= 3
| project TimeGenerated, Caller, CallerIpAddress, VMs, Operations, VmList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Register approved deployment and patch automation callers in kv_approved_automation.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
