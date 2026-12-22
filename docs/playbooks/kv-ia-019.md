# [KV-IA-019] Emergency Break-Glass Account Sign-In Activity

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Scheduled InitialAccess detection for Emergency Break-Glass Account Sign-In Activity using SigninLogs (MITRE ATT&CK T1078.004), correlating Account (UserPrincipalName); IP (IPAddress).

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
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
