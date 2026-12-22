# [KV-CA-113] Azure Function Master Host Keys Retrieved by Non-Owner

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Function Master Host Keys Retrieved by Non-Owner. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue in~ ("MICROSOFT.WEB/SITES/HOST/LISTKEYS/ACTION", "MICROSOFT.WEB/SITES/FUNCTIONS/LISTKEYS/ACTION", "MICROSOFT.WEB/SITES/FUNCTIONS/LISTSECRETS/ACTION")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching azure function master host keys retrieved by non-owner and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the azure function master host keys retrieved by non-owner control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azure function master host keys retrieved by non-owner, then verify logging and alerts remain enabled.
