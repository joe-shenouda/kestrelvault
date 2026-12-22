# [KV-CA-028] Password Spray Source Achieving Valid Credential Match

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Password Spray Source Achieving Valid Credential Match using SigninLogs (MITRE ATT&CK T1110.003), correlating Account (UserPrincipalName); IP (IPAddress).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let Spray = SigninLogs
| where TimeGenerated > ago(2h)
| where ResultType in ("50126", "50053")
| summarize Targets = dcount(UserPrincipalName), Failures = count(), LastFail = max(TimeGenerated) by IPAddress
| where Targets >= 8;
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| join kind=inner (Spray) on IPAddress
| where TimeGenerated between (LastFail .. (LastFail + 30m))
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, Targets, Failures, LastFail
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching password spray source achieving valid credential match and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
