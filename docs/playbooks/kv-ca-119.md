# [KV-CA-119] Bulk Enumeration of Azure Logic App Trigger Secrets

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Enumeration of Azure Logic App Trigger Secrets. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.LOGIC/WORKFLOWS/TRIGGERS/LISTCALLBACKURL/ACTION", "MICROSOFT.LOGIC/WORKFLOWS/LISTCALLBACKURL/ACTION")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| summarize Listings = count(), Workflows = dcount(Resource), WorkflowList = make_set(Resource, 5) by Caller, CallerIpAddress
| where Listings >= 3
| project TimeGenerated = now(), Caller, CallerIpAddress, Listings, Workflows, WorkflowList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching bulk enumeration of azure logic app trigger secrets and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the bulk enumeration of azure logic app trigger secrets control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to bulk enumeration of azure logic app trigger secrets, then verify logging and alerts remain enabled.
