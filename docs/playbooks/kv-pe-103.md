# [KV-PE-103] Unapproved Direct Code Deployment to Azure Function App

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unapproved Direct Code Deployment to Azure Function App. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.WEB/SITES/FUNCTIONS/WRITE", "MICROSOFT.WEB/SITES/FUNCTIONS/PUBLISH/ACTION", "MICROSOFT.WEB/SITES/DEPLOYMENTS/WRITE", "MICROSOFT.WEB/SITES/ZIPDEPLOY/ACTION")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, ActivityStatusValue
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Function code deployments must flow through the approved CI/CD service principal and deployment slot process.

## Analyst Triage Steps
1. Compare the unapproved direct code deployment to azure function app control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to unapproved direct code deployment to azure function app, then verify logging and alerts remain enabled.
