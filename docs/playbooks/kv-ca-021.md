# [KV-CA-021] Admin Refresh Token Pivoted Across Multiple Cloud Clients

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Admin Refresh Token Pivoted Across Multiple Cloud Clients using SigninLogs (MITRE ATT&CK T1550.001, T1528), correlating Account (UserPrincipalName); IP (PrimaryIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where isnotempty(SessionId)
| where AppDisplayName has_any ("Azure Portal", "Microsoft 365 Admin Center", "Microsoft Azure Management", "Exchange Online", "SharePoint Online", "Microsoft Graph")
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| summarize Apps = dcount(AppDisplayName), AppList = make_set(AppDisplayName, 5), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by UserPrincipalName, SessionId
| where Apps >= 3
| extend PrimaryIP = tostring(IPList[0])
| project UserPrincipalName, SessionId, PrimaryIP, Apps, AppList, IPs
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching admin refresh token pivoted across multiple cloud clients and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, PrimaryIP to validate whether the activity matches an approved change or expected administrative workflow. Check allowlist alignment against kv_trusted_asns.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
