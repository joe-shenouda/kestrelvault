# [KV-EX-023] Anomalous Bulk Export of Sensitive Power BI Reports

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1530
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for Anomalous Bulk Export of Sensitive Power BI Reports using PowerBIActivity (MITRE ATT&CK T1530), correlating Account (ActorName); IP (SrcIpAddr).

## Required Telemetry
- **Connectors:** Microsoft Sentinel
- **Tables:** `PowerBIActivity`
- **Entity mappings:** Account:FullName -> `ActorName`, IP:Address -> `SrcIpAddr`

## Detection Query (KQL)
```kql
PowerBIActivity
| where TimeGenerated > ago(1h)
| where Activity has_any ("ExportReport", "ExportData", "Export", "Download") or EventOriginalType has_any ("ExportReport", "ExportData")
| summarize TimeGenerated = max(TimeGenerated), Exports = count(), Reports = dcount(ReportName), Datasets = dcount(DatasetName) by ActorName, SrcIpAddr
| where Exports >= 20
| project TimeGenerated, ActorName, SrcIpAddr, Exports, Reports, Datasets
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved reporting service accounts and scheduled subscriptions need a named user and IP exception.

## Analyst Triage Steps
1. Inspect the triggering PowerBIActivity record(s) and pivot on ActorName, SrcIpAddr to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting PowerBIActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
