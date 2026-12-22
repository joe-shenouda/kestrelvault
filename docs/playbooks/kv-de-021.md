# [KV-DE-021] Sentinel Automation Rule Disabled Outside Pipeline

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Sentinel Automation Rule Disabled Outside Pipeline. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
let ApprovedPrincipals = _GetWatchlist('kv_approved_automation') | project Principal = tostring(PrincipalName);
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.SECURITYINSIGHTS/AUTOMATIONRULES/WRITE", "MICROSOFT.SECURITYINSIGHTS/AUTOMATIONRULES/DELETE", "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/PROVIDERS/AUTOMATIONRULES/WRITE")
| where Caller !in~ (ApprovedPrincipals)
| where OperationNameValue has "DELETE" or tostring(Properties) has_any ("\"enabled\":false", "Disabled", "disabled", "enabled")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_automation`
- **Guidance:** Exclude verified administrative workflows matching sentinel automation rule disabled outside pipeline and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the sentinel automation rule disabled outside pipeline control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to sentinel automation rule disabled outside pipeline, then verify logging and alerts remain enabled.
