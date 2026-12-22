# [KV-PE-013] New Cloud-Only Account Created and Granted Admin Rights

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1136.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for New Cloud-Only Account Created and Granted Admin Rights using AuditLogs (MITRE ATT&CK T1136.003), correlating Account (UserPrincipalName).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`

## Detection Query (KQL)
```kql
let NewUsers = AuditLogs
| where TimeGenerated > ago(2h) and Result == "success"
| where OperationName in~ ("Add user", "Create user")
| extend NewUpn = tolower(tostring(TargetResources[0].userPrincipalName))
| where isnotempty(NewUpn)
| project CreatedTime = TimeGenerated, NewUpn, CreatedBy = tostring(InitiatedBy.user.userPrincipalName);
let AdminGrants = AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName has_any ("Add member to role", "Add eligible member to role")
| extend TargetUser = tolower(tostring(TargetResources[0].userPrincipalName)), RoleName = tostring(TargetResources[0].displayName), GrantActor = tostring(InitiatedBy.user.userPrincipalName), GrantIP = tostring(InitiatedBy.user.ipAddress)
| project GrantTime = TimeGenerated, TargetUser, RoleName, GrantActor, GrantIP;
NewUsers
| join kind=inner (AdminGrants) on $left.NewUpn == $right.TargetUser
| where GrantTime between (CreatedTime .. (CreatedTime + 1h))
| project TimeGenerated = GrantTime, UserPrincipalName = NewUpn, RoleName, GrantActor, GrantIP, CreatedTime, CreatedBy
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved joiner-mover-leaver automation accounts may create and license users, but must never grant directory roles.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs record(s) and pivot on UserPrincipalName to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
