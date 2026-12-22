# [KV-PE-007] New Owner Attached to High-Privilege Enterprise Application

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.001, T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
New Owner Attached to High-Privilege Enterprise Application. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Add owner to application", "Add owner to service principal", "Add owner to group")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetApp = tostring(TargetResources[0].displayName), NewOwner = tostring(TargetResources[0].modifiedProperties)
| project TimeGenerated, Actor, ActorIP, TargetApp, NewOwner, OperationName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Application ownership transfers require an approved owner record and should be limited to high-privilege apps.

## Analyst Triage Steps
1. Review the new owner attached to high-privilege enterprise application alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate new owner attached to high-privilege enterprise application and determine scope.

## Containment Steps
1. Contain the affected entity associated with new owner attached to high-privilege enterprise application using the least disruptive control and preserve evidence.
2. Remediate the root cause for new owner attached to high-privilege enterprise application, rotate exposed credentials, and document the validation outcome.
