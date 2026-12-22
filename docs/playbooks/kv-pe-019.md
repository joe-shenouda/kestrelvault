# [KV-PE-019] External Redirect URI Added to Enterprise Application

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for External Redirect URI Added to Enterprise Application using AuditLogs (MITRE ATT&CK T1098.001), correlating Account (Actor); IP (ActorIP).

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
1. Inspect the triggering AuditLogs record(s) and pivot on Actor, ActorIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
