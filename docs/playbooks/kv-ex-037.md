# [KV-EX-037] Azure Cosmos DB Production Account Deletion Initiated

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1552.001, T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Cosmos DB Production Account Deletion Initiated. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Compare the azure cosmos db production account deletion initiated control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azure cosmos db production account deletion initiated, then verify logging and alerts remain enabled.
