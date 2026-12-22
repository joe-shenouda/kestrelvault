# [KV-EX-049] Large eDiscovery Export Downloaded From Untrusted IP

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1530
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Exfiltration detection for Large eDiscovery Export Downloaded From Untrusted IP using OfficeActivity (MITRE ATT&CK T1530), correlating Account (UserId); IP (ClientIP).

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
| summarize TimeGenerated = max(TimeGenerated), Exports = count(), Operations = dcount(Operation) by UserId, ClientIP
| project TimeGenerated, UserId, ClientIP, Exports, Operations
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Approved eDiscovery downloads must originate from a compliant workstation range registered in kv_trusted_ips.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
