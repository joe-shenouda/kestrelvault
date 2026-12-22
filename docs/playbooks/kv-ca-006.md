# [KV-CA-006] Refresh Token Replay With Divergent OS Fingerprint

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Refresh Token Replay With Divergent OS Fingerprint using SigninLogs (MITRE ATT&CK T1550.001, T1528), correlating Account (UserPrincipalName); IP (PrimaryIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend OS = tostring(DeviceDetail.operatingSystem)
| where isnotempty(OS) and isnotempty(OriginalRequestId)
| summarize OSs = dcount(OS), OSList = make_set(OS, 5), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by UserPrincipalName, OriginalRequestId
| where OSs >= 2 and IPs >= 2
| extend PrimaryIP = tostring(IPList[0])
| project UserPrincipalName, OriginalRequestId, OSs, OSList, IPs, PrimaryIP
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching refresh token replay with divergent os fingerprint and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, PrimaryIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
