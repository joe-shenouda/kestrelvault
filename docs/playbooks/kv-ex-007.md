# [KV-EX-007] Anomalous Bulk SharePoint or OneDrive File Downloads

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1530
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Anomalous Bulk SharePoint or OneDrive File Downloads. Analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where OfficeWorkload in~ ("SharePoint", "OneDrive")
| where Operation in~ ("FileDownloaded", "FileSyncDownloadedFull", "FileAccessed", "FileDownloaded")
| summarize Downloads = count(), Files = dcount(OfficeObjectId), Sites = dcount(Site_Url) by UserId, ClientIP
| where Downloads >= 50 or Files >= 25
| project TimeGenerated = now(), UserId, ClientIP, Downloads, Files, Sites
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved migration and eDiscovery accounts need a named service account and documented project scope.

## Analyst Triage Steps
1. Compare the anomalous bulk sharepoint or onedrive file downloads change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
