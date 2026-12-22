# [KV-CA-120] Workspace Shared Keys Listed by Non-Security Administrator

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Workspace Shared Keys Listed by Non-Security Administrator. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/SHAREDKEYS/ACTION", "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/LISTKEYS/ACTION")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, ActivityStatusValue
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Agent onboarding automation should use least-privilege identities and be registered in kv_approved_automation.

## Analyst Triage Steps
1. Review the workspace shared keys listed by non-security administrator alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate workspace shared keys listed by non-security administrator and determine scope.

## Containment Steps
1. Contain the affected entity associated with workspace shared keys listed by non-security administrator using the least disruptive control and preserve evidence.
2. Remediate the root cause for workspace shared keys listed by non-security administrator, rotate exposed credentials, and document the validation outcome.
