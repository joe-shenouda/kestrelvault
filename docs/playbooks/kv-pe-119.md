# [KV-PE-119] Microsoft Defender for Cloud Pricing Tier Downgraded

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Microsoft Defender for Cloud Pricing Tier Downgraded. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.SECURITY/PRICINGS/WRITE", "MICROSOFT.SECURITY/PRICINGS/DELETE", "MICROSOFT.SECURITY/AUTOPROVISIONINGSETTINGS/WRITE")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Defender for Cloud pricing tier changes require CISO approval and must not reduce protection below the agreed baseline.

## Analyst Triage Steps
1. Compare the microsoft defender for cloud pricing tier downgraded control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to microsoft defender for cloud pricing tier downgraded, then verify logging and alerts remain enabled.
