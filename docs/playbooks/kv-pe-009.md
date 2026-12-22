# [KV-PE-009] Account Added to Role-Assignable Security Group

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Account Added to Role-Assignable Security Group using AuditLogs (MITRE ATT&CK T1098.003), correlating Account (Actor); IP (ActorIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Add member to group", "Add member to role-assignable group")
| where tostring(TargetResources[0].displayName) has_any ("Admin", "Privileged", "Role", "Tier 0", "Tier-0")
    or tostring(TargetResources[0].modifiedProperties) has "isAssignableToRole"
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetGroup = tostring(TargetResources[0].displayName), Member = tostring(TargetResources[0].modifiedProperties)
| project TimeGenerated, Actor, ActorIP, TargetGroup, Member, OperationName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Privileged role-assignable group membership changes require approval from the identity governance owner.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs record(s) and pivot on Actor, ActorIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
