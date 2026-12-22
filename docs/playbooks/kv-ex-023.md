# [KV-EX-023] Anomalous Bulk Export of Sensitive Power BI Reports

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1530
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Anomalous Bulk Export of Sensitive Power BI Reports. Analyzes PowerBIActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Sentinel
- **Tables:** `PowerBIActivity`
- **Entity mappings:** Account:FullName -> `ActorName`, IP:Address -> `SrcIpAddr`

## Detection Query (KQL)
```kql
PowerBIActivity
| where TimeGenerated > ago(1h)
| where Activity has_any ("ExportReport", "ExportData", "Export", "Download") or EventOriginalType has_any ("ExportReport", "ExportData")
| summarize Exports = count(), Reports = dcount(ReportName), Datasets = dcount(DatasetName) by ActorName, SrcIpAddr
| where Exports >= 20
| project TimeGenerated = now(), ActorName, SrcIpAddr, Exports, Reports, Datasets
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved reporting service accounts and scheduled subscriptions need a named user and IP exception.

## Analyst Triage Steps
1. Review the anomalous bulk export of sensitive power bi reports network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for anomalous bulk export of sensitive power bi reports.
