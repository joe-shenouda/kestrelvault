# [KV-PE-027] New Pass-Through Authentication Agent Registered in Tenant

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1484.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
New Pass-Through Authentication Agent Registered in Tenant. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Pass-through authentication", "PTA", "Add agent", "Register agent", "Update agent", "Authentication Agent")
    or tostring(TargetResources) has_any ("Pass-through", "PassThrough", "PTA", "Authentication Agent", "OnPremises")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetName = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, TargetName, OperationName, TargetDetails = tostring(TargetResources)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Only the Entra Connect administrator may register PTA agents, and every agent host must be inventoried.

## Analyst Triage Steps
1. Review the new pass-through authentication agent registered in tenant alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate new pass-through authentication agent registered in tenant and determine scope.

## Containment Steps
1. Contain the affected entity associated with new pass-through authentication agent registered in tenant using the least disruptive control and preserve evidence.
2. Remediate the root cause for new pass-through authentication agent registered in tenant, rotate exposed credentials, and document the validation outcome.
