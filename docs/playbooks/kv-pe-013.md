# [KV-PE-013] New Cloud-Only Account Created and Granted Admin Rights

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1136.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
New Cloud-Only Account Created and Granted Admin Rights. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Verify with the account owner whether the new cloud-only account created and granted admin rights activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to new cloud-only account created and granted admin rights.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with new cloud-only account created and granted admin rights, and block confirmed malicious infrastructure.
