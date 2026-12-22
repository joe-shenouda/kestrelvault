# [KV-CA-087] Hybrid Identity Sync Account Used Outside Designated Server

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Hybrid Identity Sync Account Used Outside Designated Server. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where UserPrincipalName matches regex @"(?i)^(sync_|msol_|adconnect)"
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, Location, ResultType, AutonomousSystemNumber
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Pin the Entra Connect sync account to designated servers and exclude only those source IPs after validation.

## Analyst Triage Steps
1. Verify with the account owner whether the hybrid identity sync account used outside designated server activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to hybrid identity sync account used outside designated server.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with hybrid identity sync account used outside designated server, and block confirmed malicious infrastructure.
