# [KV-PE-101] Custom Azure RBAC Role Created With Wildcard Actions

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Custom Azure RBAC Role Created With Wildcard Actions. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue =~ "MICROSOFT.AUTHORIZATION/ROLEDEFINITIONS/WRITE"
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| where tostring(Properties) has_any ("\"actions\":[\"*\"", "\"actions\": [\"*\"", "\"*\"")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Custom RBAC roles must follow least privilege; wildcard actions require security approval and a documented review date.

## Analyst Triage Steps
1. Compare the custom azure rbac role created with wildcard actions control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to custom azure rbac role created with wildcard actions, then verify logging and alerts remain enabled.
