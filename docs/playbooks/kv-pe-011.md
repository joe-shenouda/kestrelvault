# [KV-PE-011] Permanent Active Privileged Role Bypassing PIM Eligibility

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Permanent Active Privileged Role Bypassing PIM Eligibility using AuditLogs (MITRE ATT&CK T1098.003), correlating Account (Actor); IP (ActorIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
let SensitiveRoles = dynamic(["Global Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator", "Application Administrator", "Cloud Application Administrator", "User Access Administrator", "Exchange Administrator", "SharePoint Administrator", "Security Administrator", "Conditional Access Administrator"]);
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName in~ ("Add member to role", "Add member to role outside of PIM (permanent)")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetUser = tostring(TargetResources[0].userPrincipalName)
| mv-expand Prop = TargetResources[0].modifiedProperties
| where tostring(Prop.displayName) == "Role.DisplayName"
| extend RoleName = trim('"', tostring(Prop.newValue))
| where RoleName in~ (SensitiveRoles)
| project TimeGenerated, Actor, ActorIP, TargetUser, RoleName, OperationName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Standing privileged access should be replaced with PIM eligibility; documented break-glass accounts are the only exception.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs record(s) and pivot on Actor, ActorIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
