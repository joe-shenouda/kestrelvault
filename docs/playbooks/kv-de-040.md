# [KV-DE-040] Azure SQL Server Auditing Policy Disabled

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure SQL Server Auditing Policy Disabled. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.SQL/SERVERS/AUDITINGSETTINGS/WRITE", "MICROSOFT.SQL/SERVERS/DATABASES/AUDITINGSETTINGS/WRITE", "MICROSOFT.SQL/SERVERS/AUDITINGSETTINGS/DELETE", "MICROSOFT.SQL/SERVERS/DATABASES/AUDITINGSETTINGS/DELETE")
| where OperationNameValue has "DELETE" or tostring(Properties) has_any ("Disabled", "false", "Off", "state")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Azure SQL auditing must remain enabled; approved maintenance changes require database-owner and security approval.

## Analyst Triage Steps
1. Compare the azure sql server auditing policy disabled control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azure sql server auditing policy disabled, then verify logging and alerts remain enabled.
