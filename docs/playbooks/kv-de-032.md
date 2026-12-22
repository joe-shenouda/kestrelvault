# [KV-DE-032] Azure Monitor or Security Agent Removed From VM

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Monitor or Security Agent Removed From VM. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.COMPUTE/VIRTUALMACHINES/EXTENSIONS/DELETE", "MICROSOFT.COMPUTE/VIRTUALMACHINES/EXTENSIONS/WRITE")
| where OperationNameValue has "DELETE" or tostring(Properties) has_any ("Uninstall", "uninstall", "Delete", "Deleting", "MicrosoftMonitoringAgent", "AzureMonitorWindowsAgent", "AzureSecurityLinuxAgent", "AzureSecurityWindowsAgent")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved agent upgrades deployed by the monitoring pipeline must be registered in kv_approved_automation.

## Analyst Triage Steps
1. Compare the azure monitor or security agent removed from vm control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azure monitor or security agent removed from vm, then verify logging and alerts remain enabled.
