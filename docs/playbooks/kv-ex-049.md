# [KV-EX-049] Large eDiscovery Export Downloaded From Untrusted IP

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1530
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Large eDiscovery Export Downloaded From Untrusted IP. Analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
OfficeActivity
| where TimeGenerated > ago(1h)
| where Operation has_any ("eDiscoveryExport", "eDiscoveryExportDownload", "ExportSearchResults", "SearchExport") or Parameters has_any ("eDiscovery", "ExportSearchResults")
| where isnotempty(ClientIP) and ClientIP !in (TrustedIPs)
| summarize Exports = count(), Operations = dcount(Operation) by UserId, ClientIP
| project TimeGenerated = now(), UserId, ClientIP, Exports, Operations
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Approved eDiscovery downloads must originate from a compliant workstation range registered in kv_trusted_ips.

## Analyst Triage Steps
1. Review the large ediscovery export downloaded from untrusted ip network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for large ediscovery export downloaded from untrusted ip.
