# [KV-IA-019] Emergency Break-Glass Account Sign-In Activity

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Emergency Break-Glass Account Sign-In Activity. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let BreakGlass = _GetWatchlist('kv_break_glass_accounts') | project UserPrincipalName = tolower(tostring(UserPrincipalName));
SigninLogs
| where TimeGenerated > ago(1h)
| extend UserPrincipalName = tolower(UserPrincipalName)
| where UserPrincipalName in (BreakGlass)
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResultType, Location, AutonomousSystemNumber
```

## Tuning & Exclusions
- **Watchlists:** `kv_break_glass_accounts`
- **Guidance:** Every break-glass sign-in requires an incident; populate kv_break_glass_accounts with only emergency accounts.

## Analyst Triage Steps
1. Verify with the account owner whether the emergency break-glass account sign-in activity activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to emergency break-glass account sign-in activity.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with emergency break-glass account sign-in activity, and block confirmed malicious infrastructure.
