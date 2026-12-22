# [KV-PE-008] Federated Identity Credential Added to App Registration

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Alerts when an external OIDC federated identity credential is attached to an Entra ID application.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`

## Detection Query (KQL)
```kql
let ApprovedCallers = _GetWatchlist('kv_approved_automation') | project Actor = tostring(PrincipalName);
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName has "federated identity credential"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| extend TargetApp = tostring(TargetResources[0].displayName)
| where Actor !in~ (ApprovedCallers)
| project TimeGenerated, Actor, OperationName, TargetApp
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_automation`
- **Guidance:** Register authorized Terraform or IaC deployment principals in kv_approved_automation.

## Analyst Triage Steps
1. Inspect the added issuer URL and subject claim on TargetApp.

## Containment Steps
1. Remove the unauthorized federated credential and audit recent token issuance.
