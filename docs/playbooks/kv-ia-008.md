# [KV-IA-008] Dormant User Account Sudden Interactive Sign-In

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Dormant User Account Sudden Interactive Sign-In. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `IdentityInfo`, `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let DormantUsers = IdentityInfo
| where TimeGenerated > ago(1d)
| where LastSeenDate < ago(30d)
| project AccountUPN = tolower(AccountUPN);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0" and IsInteractive == true
| extend UserPrincipalName = tolower(UserPrincipalName)
| join kind=inner (DormantUsers) on $left.UserPrincipalName == $right.AccountUPN
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, Location, AutonomousSystemNumber
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude break-glass accounts and documented long-term leave accounts in a scoped exception.

## Analyst Triage Steps
1. Verify with the account owner whether the dormant user account sudden interactive sign-in activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to dormant user account sudden interactive sign-in.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with dormant user account sudden interactive sign-in, and block confirmed malicious infrastructure.
