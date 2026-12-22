# [KV-PE-001] Secret or Certificate Added to Entra ID Application

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Alerts when a new key or secret credential is attached to an Entra ID application or service principal.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName has_any ("Add service principal credentials", "Update application - Certificates and secrets management")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), TargetApp = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, OperationName, TargetApp
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude approved automated certificate rotation pipelines by service principal ID.

## Analyst Triage Steps
1. Confirm change ticket authorization with Actor and app owner.

## Containment Steps
1. Remove unauthorized app credential and review application sign-in logs.
