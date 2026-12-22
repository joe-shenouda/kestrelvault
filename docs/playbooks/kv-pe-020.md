# [KV-PE-020] Previously Disabled Account Re-Enabled Outside Provisioning

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1136.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Previously Disabled Account Re-Enabled Outside Provisioning using AuditLogs (MITRE ATT&CK T1136.001), correlating Account (Actor); IP (ActorIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName has_any ("Enable account", "Update user", "Set user")
| where tostring(TargetResources[0].modifiedProperties) has "AccountEnabled"
| where tostring(TargetResources[0].modifiedProperties) has_any ("true", "True")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetUser = tostring(TargetResources[0].userPrincipalName)
| project TimeGenerated, Actor, ActorIP, TargetUser, OperationName, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** HR-driven rehires must flow through the approved joiner-mover-leaver provisioning service principal, not manual edits.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs record(s) and pivot on Actor, ActorIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
