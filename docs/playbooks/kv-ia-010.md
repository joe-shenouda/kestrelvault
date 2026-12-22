# [KV-IA-010] Scripted HTTP Client Library Sign-In by Human Account

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scripted HTTP Client Library Sign-In by Human Account. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where UserAgent has_any ("python-requests", "python-urllib", "aiohttp", "httpx", "urllib3", "requests/")
| where UserType !in~ ("Application", "Service")
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, AppDisplayName, UserAgent
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching scripted http client library sign-in by human account and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the scripted http client library sign-in by human account alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the scripted http client library sign-in by human account event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to scripted http client library sign-in by human account, then rotate credentials used on the host.
