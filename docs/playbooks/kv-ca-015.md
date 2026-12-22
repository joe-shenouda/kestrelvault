# [KV-CA-015] User Graph Token Replayed by Automated Script Client

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for User Graph Token Replayed by Automated Script Client using SigninLogs (MITRE ATT&CK T1550.001, T1528), correlating Account (UserPrincipalName); IP (IPAddress).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where AppDisplayName has_any ("Microsoft Graph", "Graph Explorer")
| where UserAgent has_any ("python-requests", "python-urllib", "curl", "Go-http-client", "PowerShell", "WinHTTP", "libwww", "Java")
| where isnotempty(SessionId)
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, AppDisplayName, SessionId, UserAgent
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching user graph token replayed by automated script client and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow. Check allowlist alignment against kv_trusted_asns.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
