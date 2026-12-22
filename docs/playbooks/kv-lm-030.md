# [KV-LM-030] Caller Accessing New Azure Subscription Immediately Post-Grant

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.007
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Caller Accessing New Azure Subscription Immediately Post-Grant. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Subscriptions = dcount(SubscriptionId), Operations = count(), Resources = dcount(Resource) by Caller, CallerIpAddress
| project TimeGenerated = now(), Caller, CallerIpAddress, Subscriptions, Operations, Resources
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved role grants for automation principals in kv_approved_automation should be excluded after review.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the caller accessing new azure subscription immediately post-grant alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the caller accessing new azure subscription immediately post-grant event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to caller accessing new azure subscription immediately post-grant, then rotate credentials used on the host.
