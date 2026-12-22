# [KV-PE-028] PIM Role Activation Approval or MFA Requirement Disabled

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
PIM Role Activation Approval or MFA Requirement Disabled. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Update role policy", "Update PIM", "Update role settings", "Update role management policy")
| where tostring(TargetResources[0].modifiedProperties) has_any ("Approval", "approval", "Mfa", "Enablement", "AuthenticationContext")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), PolicyName = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, PolicyName, OperationName, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** PIM policy changes require approval from the privileged access governance owner and must retain MFA and justification.

## Analyst Triage Steps
1. Verify with the account owner whether the pim role activation approval or mfa requirement disabled activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to pim role activation approval or mfa requirement disabled.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with pim role activation approval or mfa requirement disabled, and block confirmed malicious infrastructure.
