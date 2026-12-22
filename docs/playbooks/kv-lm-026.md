# [KV-LM-026] Azure VM Serial Console Accessed by Unusual Principal

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.007
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Azure VM Serial Console Accessed by Unusual Principal. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.COMPUTE/VIRTUALMACHINES/SERIALCONSOLE/ACTION", "MICROSOFT.SERIALCONSOLE/CONSOLE/ACTION", "MICROSOFT.SERIALCONSOLE/CONNECT/ACTION")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Serial console access must be limited to break-glass administrators and recorded in the incident or change ticket.

## Analyst Triage Steps
1. Compare the azure vm serial console accessed by unusual principal control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azure vm serial console accessed by unusual principal, then verify logging and alerts remain enabled.
