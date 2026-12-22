# [KV-PE-091] Azure VM Custom Script Extension Deployed Outside Pipeline

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Flags Azure VM extension installations initiated by callers absent from approved automation watchlists.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
let ApprovedCallers = _GetWatchlist('kv_approved_automation') | project Caller = tostring(PrincipalName);
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue =~ "Microsoft.Compute/virtualMachines/extensions/write"
| where Caller !in~ (ApprovedCallers)
| project TimeGenerated, Caller, CallerIpAddress, SubscriptionId, ResourceGroup, Resource
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_automation`
- **Guidance:** Register CI/CD deployment service principals in kv_approved_automation.

## Analyst Triage Steps
1. Inspect extension properties and script payload deployed to the target VM.

## Containment Steps
1. Remove the unauthorized VM extension and isolate the workload.
