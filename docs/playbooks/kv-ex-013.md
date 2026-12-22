# [KV-EX-013] Multiple VM Disk Snapshots Exported Outside Subscription

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1537
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Multiple VM Disk Snapshots Exported Outside Subscription. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.COMPUTE/SNAPSHOTS/BEGINGETACCESS/ACTION", "MICROSOFT.COMPUTE/DISKS/BEGINGETACCESS/ACTION")
| summarize Grants = count(), Disks = dcount(Resource), ResourceGroups = dcount(ResourceGroup) by Caller, CallerIpAddress
| where Disks >= 3
| project TimeGenerated = now(), Caller, CallerIpAddress, Grants, Disks, ResourceGroups
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup snapshot exports require a dedicated automation identity and documented retention policy.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the multiple vm disk snapshots exported outside subscription alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the multiple vm disk snapshots exported outside subscription event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to multiple vm disk snapshots exported outside subscription, then rotate credentials used on the host.
