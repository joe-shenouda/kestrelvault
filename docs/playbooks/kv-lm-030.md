# [KV-LM-030] Caller Accessing New Azure Subscription Immediately Post-Grant

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.007
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for Caller Accessing New Azure Subscription Immediately Post-Grant using AzureActivity (MITRE ATT&CK T1021.007), correlating Account (Caller); IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
let Grants = AzureActivity
| where TimeGenerated > ago(2h) and ActivityStatusValue =~ "Success"
| where OperationNameValue =~ "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"
| project GrantTime = TimeGenerated, GrantCaller = Caller;
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| join kind=inner (Grants) on $left.Caller == $right.GrantCaller
| where TimeGenerated between (GrantTime .. (GrantTime + 1h)) and TimeGenerated > GrantTime
| summarize TimeGenerated = max(TimeGenerated), Subscriptions = dcount(SubscriptionId), Operations = count(), Resources = dcount(Resource) by Caller, CallerIpAddress
| project TimeGenerated, Caller, CallerIpAddress, Subscriptions, Operations, Resources
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved role grants for automation principals in kv_approved_automation should be excluded after review.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
