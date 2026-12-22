# [KV-EX-038] Bulk Deletion of SharePoint Files or Document Libraries

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for Bulk Deletion of SharePoint Files or Document Libraries using OfficeActivity (MITRE ATT&CK T1485), correlating Account (UserId); IP (ClientIP).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "SharePoint"
| where Operation in~ ("FileDeleted", "FileRecycled", "FolderDeleted", "SiteDeleted", "FileDeletedFirstStageRecycleBin", "FileDeletedSecondStageRecycleBin")
| summarize TimeGenerated = max(TimeGenerated), Deletions = count(), Objects = dcount(OfficeObjectId), Sites = dcount(Site_Url) by UserId, ClientIP
| where Deletions >= 50
| project TimeGenerated, UserId, ClientIP, Deletions, Objects, Sites
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved migration and cleanup scripts must use a named service account and documented retention policy.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
