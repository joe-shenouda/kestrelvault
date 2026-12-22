# [KV-CA-005] MFA Denied Repeatedly Before Approval From New IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1621
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for MFA Denied Repeatedly Before Approval From New IP using SigninLogs (MITRE ATT&CK T1621), correlating Account (UserPrincipalName); IP (IPAddress).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let Denied = SigninLogs
| where TimeGenerated > ago(2h) and ResultType in ("500121", "50074")
| summarize Denials = count(), FirstDenial = min(TimeGenerated), LastDenial = max(TimeGenerated) by UserPrincipalName, IPAddress
| where Denials >= 3;
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| join kind=inner (Denied) on UserPrincipalName, IPAddress
| where TimeGenerated between (LastDenial .. (LastDenial + 15m))
| project TimeGenerated, UserPrincipalName, IPAddress, Denials, FirstDenial, LastDenial, AppDisplayName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching mfa denied repeatedly before approval from new ip and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
