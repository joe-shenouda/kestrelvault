# [KV-PE-093] Unauthorized Azure Automation Runbook Created or Published

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized Azure Automation Runbook Created or Published. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.AUTOMATION/AUTOMATIONACCOUNTS/RUNBOOKS/WRITE", "MICROSOFT.AUTOMATION/AUTOMATIONACCOUNTS/RUNBOOKS/DRAFT/WRITE", "MICROSOFT.AUTOMATION/AUTOMATIONACCOUNTS/RUNBOOKS/PUBLISH/ACTION")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, ActivityStatusValue
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Runbook changes must be deployed through the approved infrastructure pipeline and linked to source control.

## Analyst Triage Steps
1. Compare the unauthorized azure automation runbook created or published control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to unauthorized azure automation runbook created or published, then verify logging and alerts remain enabled.
