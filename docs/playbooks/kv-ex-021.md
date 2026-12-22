# [KV-EX-021] Bulk File Download Across Multiple Teams Channels

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1530
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for Bulk File Download Across Multiple Teams Channels using OfficeActivity (MITRE ATT&CK T1530), correlating Account (UserId); IP (ClientIP).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where OfficeWorkload in~ ("MicrosoftTeams", "Teams")
| where Operation has_any ("FileDownloaded", "FileAccessed", "FileSyncDownloadedFull")
| summarize TimeGenerated = max(TimeGenerated), Downloads = count(), Files = dcount(OfficeObjectId), Teams = dcount(TeamName), Channels = dcount(ChannelName) by UserId, ClientIP
| where Downloads >= 50 or Files >= 25
| project TimeGenerated, UserId, ClientIP, Downloads, Files, Teams, Channels
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved Teams retention and compliance exports must use the eDiscovery pipeline, not interactive bulk downloads.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
