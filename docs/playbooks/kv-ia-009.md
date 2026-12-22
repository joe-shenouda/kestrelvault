# [KV-IA-009] Automated Headless Browser User-Agent Authentication

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Automated Headless Browser User-Agent Authentication. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where UserAgent has_any ("HeadlessChrome", "PhantomJS", "Selenium", "Playwright", "Puppeteer", "Headless", "python-requests")
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, AppDisplayName, UserAgent, Location
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching automated headless browser user-agent authentication and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the automated headless browser user-agent authentication alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the automated headless browser user-agent authentication event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to automated headless browser user-agent authentication, then rotate credentials used on the host.
