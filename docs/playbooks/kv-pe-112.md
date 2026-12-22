# [KV-PE-112] Microsoft Sentinel Analytics Rule Disabled or Deleted

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Detects deletion or unauthorized modification of Sentinel alert rules outside approved CI/CD pipelines.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
let ApprovedCallers = _GetWatchlist('kv_approved_automation') | project Caller = tostring(PrincipalName);
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue =~ "Microsoft.SecurityInsights/alertRules/delete"
| where Caller !in~ (ApprovedCallers)
| project TimeGenerated, Caller, CallerIpAddress, SubscriptionId, ResourceGroup, Resource
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_automation`
- **Guidance:** Register the KestrelVault CD service principal in kv_approved_automation.

## Analyst Triage Steps
1. Verify with SOC engineering whether the rule removal was planned.

## Containment Steps
1. Re-deploy the Sentinel rule bundle and audit the caller's recent AzureActivity.
