# [KV-DE-037] High-Risk Cloud App Manually Marked Sanctioned

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
High-Risk Cloud App Manually Marked Sanctioned. Analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("sanction", "Sanction", "cloud app", "Cloud App", "shadow IT")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetApp = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, TargetApp, OperationName, TargetDetails = tostring(TargetResources)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Cloud app sanction overrides require an application-governance review and a documented business owner.

## Analyst Triage Steps
1. Review the high-risk cloud app manually marked sanctioned alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate high-risk cloud app manually marked sanctioned and determine scope.

## Containment Steps
1. Contain the affected entity associated with high-risk cloud app manually marked sanctioned using the least disruptive control and preserve evidence.
2. Remediate the root cause for high-risk cloud app manually marked sanctioned, rotate exposed credentials, and document the validation outcome.
