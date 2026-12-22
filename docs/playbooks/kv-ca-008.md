# [KV-CA-008] Active Session Shifted Across Incompatible Browsers

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Active Session Shifted Across Incompatible Browsers using SigninLogs (MITRE ATT&CK T1550.001), correlating Account (UserPrincipalName); IP (PrimaryIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend Browser = tostring(DeviceDetail.browser)
| where isnotempty(SessionId) and isnotempty(Browser)
| summarize Browsers = dcount(Browser), BrowserList = make_set(Browser, 5), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by UserPrincipalName, SessionId
| where Browsers >= 2 and IPs >= 2
| extend PrimaryIP = tostring(IPList[0])
| project UserPrincipalName, SessionId, Browsers, BrowserList, IPs, PrimaryIP
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching active session shifted across incompatible browsers and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, PrimaryIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
