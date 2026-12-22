# [KV-PE-042] Legacy SharePoint App-Only Principal Registered

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Legacy SharePoint App-Only Principal Registered using AuditLogs (MITRE ATT&CK T1098.001), correlating Account (Actor); IP (ActorIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName has_any ("Add service principal", "Add application", "Add app role assignment", "Add delegated permission grant")
| where tostring(TargetResources) has_any ("Sites.FullControl.All", "Sites.Manage.All", "Sites.ReadWrite.All", "AppOnly", "SharePoint")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetApp = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, TargetApp, OperationName, TargetDetails = tostring(TargetResources)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Legacy SharePoint app-only principals are deprecated; approved migrations must use certificate-backed Entra applications.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs record(s) and pivot on Actor, ActorIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
