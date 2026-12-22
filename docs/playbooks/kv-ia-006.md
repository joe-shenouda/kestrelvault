# [KV-IA-006] Entra ID Authentication via Tor Exit Infrastructure

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Entra ID Authentication via Tor Exit Infrastructure. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where RiskEventTypes_V2 has "anonymizedIP"
| where UserAgent has_any ("Tor", "tor", "Torbrowser", "torbrowser")
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, Location, AppDisplayName, UserAgent, RiskEventTypes_V2
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching entra id authentication via tor exit infrastructure and record every approved exception in change control.

## Analyst Triage Steps
1. Review the entra id authentication via tor exit infrastructure alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate entra id authentication via tor exit infrastructure and determine scope.

## Containment Steps
1. Contain the affected entity associated with entra id authentication via tor exit infrastructure using the least disruptive control and preserve evidence.
2. Remediate the root cause for entra id authentication via tor exit infrastructure, rotate exposed credentials, and document the validation outcome.
