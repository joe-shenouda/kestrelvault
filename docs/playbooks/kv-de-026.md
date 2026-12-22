# [KV-DE-026] Azure Key Vault Diagnostic Settings Removed

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1555.006, T1562.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled DefenseEvasion detection for Azure Key Vault Diagnostic Settings Removed using AzureActivity (MITRE ATT&CK T1555.006, T1562.008), correlating Account (Caller); IP (CallerIpAddress).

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
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
