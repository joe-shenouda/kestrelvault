# [KV-CA-115] High-Volume SharePoint Search Queries for Credential Keywords

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1213
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for High-Volume SharePoint Search Queries for Credential Keywords using OfficeActivity (MITRE ATT&CK T1213), correlating Account (UserId); IP (ClientIP).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where OfficeWorkload =~ "SharePoint"
| where Operation has_any ("Search", "SearchQuery")
| where Parameters has_any ("password", "passwd", "vpn", "secret", "credential", "token", "connection string")
| summarize TimeGenerated = max(TimeGenerated), Searches = count(), DistinctQueries = dcount(Parameters) by UserId, ClientIP
| where Searches >= 10
| project TimeGenerated, UserId, ClientIP, Searches, DistinctQueries
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Data-loss investigations and eDiscovery queries must be approved and logged by the compliance team.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
