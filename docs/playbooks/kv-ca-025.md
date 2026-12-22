# [KV-CA-025] Continued Token Usage After Session Revocation Event

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Continued Token Usage After Session Revocation Event. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`, `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let Revocations = AuditLogs
| where TimeGenerated > ago(2h) and Result =~ "success"
| where OperationName has_any ("Revoke user sessions", "Revoke sign-in sessions", "Invalidate all refresh tokens", "User revoked all refresh tokens")
| extend UserPrincipalName = tolower(tostring(TargetResources[0].userPrincipalName))
| where isnotempty(UserPrincipalName)
| project RevokeTime = TimeGenerated, UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend UserPrincipalName = tolower(UserPrincipalName)
| join kind=inner (Revocations) on UserPrincipalName
| where TimeGenerated > RevokeTime
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, SessionId, RevokeTime
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow a documented propagation delay of up to five minutes for session revocation before suppressing a source.

## Analyst Triage Steps
1. Verify with the account owner whether the continued token usage after session revocation event activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to continued token usage after session revocation event.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with continued token usage after session revocation event, and block confirmed malicious infrastructure.
