# [KV-CA-033] Sustained Brute-Force Attempts Against Tier-0 Accounts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Sustained Brute-Force Attempts Against Tier-0 Accounts using SigninLogs (MITRE ATT&CK T1110.001), correlating Account (UserPrincipalName); IP (PrimaryIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| where AppDisplayName has_any ("Azure Portal", "Microsoft 365 Admin Center", "Microsoft Azure Management", "Exchange Online", "SharePoint Online")
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by UserPrincipalName
| where Failures >= 10
| extend PrimaryIP = tostring(IPList[0])
| project TimeGenerated, UserPrincipalName, PrimaryIP, Failures, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching sustained brute-force attempts against tier-0 accounts and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, PrimaryIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
