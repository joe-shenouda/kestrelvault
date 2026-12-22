# [KV-EX-013] Multiple VM Disk Snapshots Exported Outside Subscription

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1537
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for Multiple VM Disk Snapshots Exported Outside Subscription using AzureActivity (MITRE ATT&CK T1537), correlating Account (Caller); IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.COMPUTE/SNAPSHOTS/BEGINGETACCESS/ACTION", "MICROSOFT.COMPUTE/DISKS/BEGINGETACCESS/ACTION")
| summarize TimeGenerated = max(TimeGenerated), Grants = count(), Disks = dcount(Resource), ResourceGroups = dcount(ResourceGroup) by Caller, CallerIpAddress
| where Disks >= 3
| project TimeGenerated, Caller, CallerIpAddress, Grants, Disks, ResourceGroups
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup snapshot exports require a dedicated automation identity and documented retention policy.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
