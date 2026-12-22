# [KV-CA-117] Anomalous Mailbox Search Targeting Password and VPN Terms

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1114.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Anomalous Mailbox Search Targeting Password and VPN Terms using OfficeActivity (MITRE ATT&CK T1114.002), correlating Account (UserId); IP (ClientIP).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where OfficeWorkload =~ "Exchange"
| where Operation in~ ("SearchQuery", "Search", "MailItemsAccessed")
| where Parameters has_any ("password", "passwd", "vpn", "credential", "secret", "passphrase", "token")
| summarize TimeGenerated = max(TimeGenerated), Searches = count(), DistinctQueries = dcount(Parameters) by UserId, ClientIP
| where Searches >= 3
| project TimeGenerated, UserId, ClientIP, Searches, DistinctQueries
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Security and eDiscovery mailbox searches require a documented case number before an exception is applied.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
