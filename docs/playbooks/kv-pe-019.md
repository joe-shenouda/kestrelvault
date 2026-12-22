# [KV-PE-019] External Redirect URI Added to Enterprise Application

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
External Redirect URI Added to Enterprise Application. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName has_any ("Update application", "Update service principal")
| where tostring(TargetResources[0].modifiedProperties) has_any ("RedirectUris", "redirectUris", "replyUrls", "ReplyUrls")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), AppName = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, AppName, OperationName, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved redirect URI changes require application-owner justification and must use exact HTTPS paths without wildcards.

## Analyst Triage Steps
1. Review the external redirect uri added to enterprise application alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate external redirect uri added to enterprise application and determine scope.

## Containment Steps
1. Contain the affected entity associated with external redirect uri added to enterprise application using the least disruptive control and preserve evidence.
2. Remediate the root cause for external redirect uri added to enterprise application, rotate exposed credentials, and document the validation outcome.
