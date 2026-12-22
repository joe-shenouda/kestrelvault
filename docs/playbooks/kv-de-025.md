# [KV-DE-025] Azure Storage Diagnostic Logging Turned Off

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Storage Diagnostic Logging Turned Off. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/"
| where ResourceId has_any ("Microsoft.Storage", "storageAccounts", "blobServices", "fileServices")
| where OperationNameValue has "DELETE" or tostring(Properties) has_any ("\"enabled\":false", "Disabled", "disabled", "enabled")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, ResourceId, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching azure storage diagnostic logging turned off and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the azure storage diagnostic logging turned off control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azure storage diagnostic logging turned off, then verify logging and alerts remain enabled.
