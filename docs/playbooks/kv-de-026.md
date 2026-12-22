# [KV-DE-026] Azure Key Vault Diagnostic Settings Removed

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1555.006, T1562.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Key Vault Diagnostic Settings Removed. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/"
| where ResourceId has_any ("Microsoft.KeyVault", "vaults")
| where OperationNameValue has "DELETE" or tostring(Properties) has_any ("\"enabled\":false", "Disabled", "disabled", "enabled")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, ResourceId, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching azure key vault diagnostic settings removed and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the azure key vault diagnostic settings removed alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the azure key vault diagnostic settings removed event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to azure key vault diagnostic settings removed, then rotate credentials used on the host.
