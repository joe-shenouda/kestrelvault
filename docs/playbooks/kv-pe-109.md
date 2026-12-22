# [KV-PE-109] Azure SQL Server Entra ID Administrator Account Replaced

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure SQL Server Entra ID Administrator Account Replaced. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.SQL/SERVERS/ADMINISTRATORS/WRITE", "MICROSOFT.SQL/SERVERS/ADMINISTRATORS/DELETE", "MICROSOFT.SQL/SERVERS/ADMINISTRATORS/ACTION")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Azure SQL Entra administrator changes require database-owner approval and must use a named security group rather than an individual.

## Analyst Triage Steps
1. Compare the azure sql server entra id administrator account replaced control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azure sql server entra id administrator account replaced, then verify logging and alerts remain enabled.
