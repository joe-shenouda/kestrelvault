# [KV-PE-020] Previously Disabled Account Re-Enabled Outside Provisioning

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1136.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Previously Disabled Account Re-Enabled Outside Provisioning. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Verify with the account owner whether the previously disabled account re-enabled outside provisioning activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to previously disabled account re-enabled outside provisioning.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with previously disabled account re-enabled outside provisioning, and block confirmed malicious infrastructure.
