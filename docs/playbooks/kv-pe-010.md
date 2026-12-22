# [KV-PE-010] External B2B Guest Granted Directory Administrative Role

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
External B2B Guest Granted Directory Administrative Role. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Add member to role", "Add eligible member to role")
| where tostring(TargetResources) has "#EXT#@"
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetUser = tostring(TargetResources[0].userPrincipalName), RoleName = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, TargetUser, RoleName, OperationName, TargetDetails = tostring(TargetResources)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Guest administrative roles are denied by policy; any approved exception must be time-bound and reviewed monthly.

## Analyst Triage Steps
1. Validate the external b2b guest granted directory administrative role directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
