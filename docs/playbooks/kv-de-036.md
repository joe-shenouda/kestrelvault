# [KV-DE-036] Bulk Dismissal of High-Risk User Alerts in Entra ID

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Dismissal of High-Risk User Alerts in Entra ID. Analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Dismiss user risk", "Dismiss risky user", "Dismiss risk detection", "Confirm user compromised")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetUser = tostring(TargetResources[0].userPrincipalName)
| summarize Dismissals = count(), Targets = dcount(TargetUser) by Actor, ActorIP
| where Dismissals >= 3
| project TimeGenerated = now(), Actor, ActorIP, Dismissals, Targets
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Risk dismissals must be justified by the identity security team and preserved in the investigation record.

## Analyst Triage Steps
1. Verify with the account owner whether the bulk dismissal of high-risk user alerts in entra id activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to bulk dismissal of high-risk user alerts in entra id.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with bulk dismissal of high-risk user alerts in entra id, and block confirmed malicious infrastructure.
