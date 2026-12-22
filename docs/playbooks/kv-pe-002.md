# [KV-PE-002] Privileged Directory Role Assigned Outside Approved Process

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Alerts when a high-privilege Entra ID directory role is granted directly outside PIM.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`

## Detection Query (KQL)
```kql
let SensitiveRoles = dynamic(["Global Administrator", "Privileged Role Administrator", "Application Administrator", "Cloud Application Administrator", "Exchange Administrator", "Hybrid Identity Administrator"]);
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName in~ ("Add member to role", "Add member to role outside of PIM (permanent)")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), TargetUser = tostring(TargetResources[0].userPrincipalName)
| mv-expand Prop = TargetResources[0].modifiedProperties
| where tostring(Prop.displayName) == "Role.DisplayName"
| extend RoleName = trim('"', tostring(Prop.newValue))
| where RoleName in~ (SensitiveRoles)
| project TimeGenerated, Actor, TargetUser, RoleName, OperationName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Suppress verified break-glass drills documented in change management.

## Analyst Triage Steps
1. Confirm ticket approval with Actor and verify recent sign-in risk for both accounts.

## Containment Steps
1. Revoke the unauthorized role assignment and invalidate active sessions.
