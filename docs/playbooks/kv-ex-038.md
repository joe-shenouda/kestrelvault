# [KV-EX-038] Bulk Deletion of SharePoint Files or Document Libraries

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Deletion of SharePoint Files or Document Libraries. Analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "SharePoint"
| where Operation in~ ("FileDeleted", "FileRecycled", "FolderDeleted", "SiteDeleted", "FileDeletedFirstStageRecycleBin", "FileDeletedSecondStageRecycleBin")
| summarize Deletions = count(), Objects = dcount(OfficeObjectId), Sites = dcount(Site_Url) by UserId, ClientIP
| where Deletions >= 50
| project TimeGenerated = now(), UserId, ClientIP, Deletions, Objects, Sites
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved migration and cleanup scripts must use a named service account and documented retention policy.

## Analyst Triage Steps
1. Compare the bulk deletion of sharepoint files or document libraries change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
