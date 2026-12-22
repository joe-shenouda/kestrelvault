# [KV-IA-106] Azure App Service Kudu SCM Access From Untrusted IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Azure App Service Kudu SCM Access From Untrusted IP using AppServiceHTTPLogs (MITRE ATT&CK T1190), correlating Host (ComputerName); IP (CIp).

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
1. Inspect the triggering AppServiceHTTPLogs record(s) and pivot on ComputerName, CIp to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AppServiceHTTPLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
