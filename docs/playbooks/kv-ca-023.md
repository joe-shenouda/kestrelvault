# [KV-CA-023] Repeated Voice Call MFA Rejections Prior to Success

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1621
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Repeated Voice Call MFA Rejections Prior to Success using SigninLogs (MITRE ATT&CK T1621), correlating Account (UserPrincipalName); IP (SuccessIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `SuccessIP`

## Detection Query (KQL)
```kql
let MfaFails = SigninLogs
| where TimeGenerated > ago(1h) and ResultType in ("500121", "50074")
| where AuthenticationDetails has_any ("Voice", "Call", "Phone")
| summarize FailCount = count(), FirstFail = min(TimeGenerated), LastFail = max(TimeGenerated) by UserPrincipalName
| where FailCount >= 3;
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| project SuccessTime = TimeGenerated, UserPrincipalName, SuccessIP = IPAddress, AppDisplayName
| join kind=inner (MfaFails) on UserPrincipalName
| where SuccessTime between (FirstFail .. (LastFail + 30m))
| project UserPrincipalName, FailCount, FirstFail, SuccessTime, SuccessIP, AppDisplayName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching repeated voice call mfa rejections prior to success and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, SuccessIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
