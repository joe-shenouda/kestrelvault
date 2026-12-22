# [KV-EX-037] Azure Cosmos DB Production Account Deletion Initiated

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1552.001, T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Exfiltration detection for Azure Cosmos DB Production Account Deletion Initiated using AzureActivity (MITRE ATT&CK T1552.001, T1485), correlating Account (Caller); IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.DOCUMENTDB/DATABASEACCOUNTS/DELETE", "MICROSOFT.DOCUMENTDB/DATABASEACCOUNTS/WRITE")
| where OperationNameValue has "DELETE" or tostring(Properties) has_any ("delete", "Delete")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Cosmos DB deletion requires a documented decommission ticket and an approved data-retention record.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
