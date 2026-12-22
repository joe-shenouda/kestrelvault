# [KV-PE-017] Administrative Unit Role Assigned to Unapproved Account

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Administrative Unit Role Assigned to Unapproved Account using AuditLogs (MITRE ATT&CK T1098.003), correlating Account (Actor); IP (ActorIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Add member to role", "Add scoped role membership", "Add eligible member to role")
| where tostring(TargetResources) has_any ("administrativeUnit", "Administrative Unit", "Scoped Role", "scopedRoleMembership")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetName = tostring(TargetResources[0].displayName), TargetUser = tostring(TargetResources[0].userPrincipalName)
| project TimeGenerated, Actor, ActorIP, TargetName, TargetUser, OperationName, TargetDetails = tostring(TargetResources)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Administrative unit scoped roles are limited to approved regional administrators with documented role scope.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs record(s) and pivot on Actor, ActorIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
