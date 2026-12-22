# [KV-PE-012] High-Privilege Graph Application Permission Granted to App

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
High-Privilege Graph Application Permission Granted to App. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName has_any ("Add app role assignment", "Add delegated permission grant", "Add OAuth2PermissionGrant", "Add service principal")
| where tostring(TargetResources) has_any ("Application.ReadWrite.All", "Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory", "Mail.ReadWrite", "Files.ReadWrite.All", "User.ReadWrite.All", "Sites.FullControl.All", "offline_access")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetApp = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, TargetApp, OperationName, TargetDetails = tostring(TargetResources)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** High-privilege Graph grants require application-owner approval and a documented business justification.

## Analyst Triage Steps
1. Review the high-privilege graph application permission granted to app alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate high-privilege graph application permission granted to app and determine scope.

## Containment Steps
1. Contain the affected entity associated with high-privilege graph application permission granted to app using the least disruptive control and preserve evidence.
2. Remediate the root cause for high-privilege graph application permission granted to app, rotate exposed credentials, and document the validation outcome.
