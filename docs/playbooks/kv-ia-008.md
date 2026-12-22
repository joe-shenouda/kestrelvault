# [KV-IA-008] Dormant User Account Sudden Interactive Sign-In

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Dormant User Account Sudden Interactive Sign-In using IdentityInfo, SigninLogs (MITRE ATT&CK T1078.004), correlating Account (UserPrincipalName); IP (IPAddress).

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
1. Inspect the triggering IdentityInfo, SigninLogs record(s) and pivot on UserPrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting IdentityInfo, SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
