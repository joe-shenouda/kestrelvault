# [KV-PE-009] Account Added to Role-Assignable Security Group

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Account Added to Role-Assignable Security Group. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Verify with the account owner whether the account added to role-assignable security group activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to account added to role-assignable security group.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with account added to role-assignable security group, and block confirmed malicious infrastructure.
