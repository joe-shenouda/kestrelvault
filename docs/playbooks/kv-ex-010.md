# [KV-EX-010] Azure Recovery Services Backup Vault Modified or Deleted

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1490
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Azure Recovery Services Backup Vault Modified or Deleted. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.RECOVERYSERVICES/VAULTS/DELETE", "MICROSOFT.RECOVERYSERVICES/VAULTS/WRITE", "MICROSOFT.DATAPROTECTION/BACKUPVAULTS/DELETE", "MICROSOFT.DATAPROTECTION/BACKUPVAULTS/WRITE")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup configuration changes must flow through the backup platform pipeline and be linked to a change ticket.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the azure recovery services backup vault modified or deleted alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the azure recovery services backup vault modified or deleted event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to azure recovery services backup vault modified or deleted, then rotate credentials used on the host.
