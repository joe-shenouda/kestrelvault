# [KV-IA-106] Azure App Service Kudu SCM Access From Untrusted IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure App Service Kudu SCM Access From Untrusted IP. The rule analyzes AppServiceHTTPLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure App Service
- **Tables:** `AppServiceHTTPLogs`
- **Entity mappings:** Host:HostName -> `ComputerName`, IP:Address -> `CIp`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
AppServiceHTTPLogs
| where TimeGenerated > ago(1h)
| where CsUriStem has_any ("/scm", "/api/scm", "/api/logstream", "/api/zipdeploy", "/api/publish", "/api/vfs", "/api/command")
| where ScStatus in (200, 201, 202, 204)
| where isnotempty(CIp) and CIp !in (TrustedIPs)
| project TimeGenerated, ComputerName, CIp, CsMethod, CsUriStem, CsQuery = CsUriQuery, ScStatus, UserAgent
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Restrict SCM access at the App Service layer and add approved deployment agents to kv_trusted_ips.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the azure app service kudu scm access from untrusted ip alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the azure app service kudu scm access from untrusted ip event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to azure app service kudu scm access from untrusted ip, then rotate credentials used on the host.
