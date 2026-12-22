# [KV-EX-011] Azure Backup Soft-Delete Protection Disabled

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1490
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Azure Backup Soft-Delete Protection Disabled. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has "MICROSOFT.RECOVERYSERVICES/VAULTS"
| where tostring(Properties) has_any ("softDelete", "softDeleteFeatureState", "Disabled", "disabled")
| where tostring(Properties) has_any ("Disabled", "disabled", "\"enabled\":false", "false")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Soft-delete may be disabled only for documented lab subscriptions with security approval.

## Analyst Triage Steps
1. Compare the azure backup soft-delete protection disabled control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azure backup soft-delete protection disabled, then verify logging and alerts remain enabled.
