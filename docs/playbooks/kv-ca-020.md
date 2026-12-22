# [KV-CA-020] Interactive Sign-In Followed by Token Replay Within 10 Minutes

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Interactive Sign-In Followed by Token Replay Within 10 Minutes using SigninLogs (MITRE ATT&CK T1550.001, T1528), correlating Account (UserPrincipalName); IP (PrimaryIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where isnotempty(OriginalRequestId)
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| summarize IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5), ASNs = dcount(ASN), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by UserPrincipalName, OriginalRequestId
| where IPs >= 2 and (LastSeen - FirstSeen) <= 10m
| extend PrimaryIP = tostring(IPList[0])
| project UserPrincipalName, OriginalRequestId, PrimaryIP, IPs, ASNs, FirstSeen, LastSeen
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching interactive sign-in followed by token replay within 10 minutes and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, PrimaryIP to validate whether the activity matches an approved change or expected administrative workflow. Check allowlist alignment against kv_trusted_asns.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
