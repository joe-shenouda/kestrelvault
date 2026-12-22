# [KV-CA-010] High-Volume Non-Interactive Token Refresh Across Apps

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for High-Volume Non-Interactive Token Refresh Across Apps using AADNonInteractiveUserSignInLogs (MITRE ATT&CK T1078.004), correlating Account (UserPrincipalName); IP (IPAddress).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AADNonInteractiveUserSignInLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| summarize TimeGenerated = max(TimeGenerated), Refreshes = count(), Apps = dcount(AppDisplayName), AppList = make_set(AppDisplayName, 5) by UserPrincipalName, IPAddress
| where Refreshes >= 50 and Apps >= 5
| project TimeGenerated, UserPrincipalName, IPAddress, Refreshes, Apps, AppList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Baseline approved long-lived application refresh patterns before raising the Refreshes threshold.

## Analyst Triage Steps
1. Inspect the triggering AADNonInteractiveUserSignInLogs record(s) and pivot on UserPrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting AADNonInteractiveUserSignInLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
