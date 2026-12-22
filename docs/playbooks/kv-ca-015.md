# [KV-CA-015] User Graph Token Replayed by Automated Script Client

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
User Graph Token Replayed by Automated Script Client. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Collect the process tree, command line, and signed parent for the user graph token replayed by automated script client alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the user graph token replayed by automated script client event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to user graph token replayed by automated script client, then rotate credentials used on the host.
