# [KV-EX-034] Anomalous Bulk Deletion of Entra ID User Accounts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Anomalous Bulk Deletion of Entra ID User Accounts. Analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Delete user", "Hard Delete user")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress)
| summarize Deletions = count() by Actor, ActorIP
| where Deletions >= 5
| project TimeGenerated = now(), Actor, ActorIP, Deletions
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved tenant cleanup and bulk offboarding must use the HR provisioning service principal and documented batch IDs.

## Analyst Triage Steps
1. Verify with the account owner whether the anomalous bulk deletion of entra id user accounts activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to anomalous bulk deletion of entra id user accounts.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with anomalous bulk deletion of entra id user accounts, and block confirmed malicious infrastructure.
