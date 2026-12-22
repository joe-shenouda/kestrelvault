# [KV-EX-039] Single User Sharing Bulk Files With External Domains

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for Single User Sharing Bulk Files With External Domains using OfficeActivity (MITRE ATT&CK T1567.002), correlating Account (UserId); IP (ClientIP).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where OfficeWorkload in~ ("SharePoint", "OneDrive")
| where Operation has_any ("SharingSet", "SharingInvitationCreated", "AnonymousLinkCreated", "AddedToSecureLink", "CompanyLinkCreated")
| where Parameters has_any ("External", "Guest", "Anyone", "Anonymous", "#EXT#@") or tostring(Event_Data) has_any ("External", "Guest", "Anyone", "Anonymous", "#EXT#@")
| summarize TimeGenerated = max(TimeGenerated), Shares = count(), Files = dcount(OfficeObjectId), Sites = dcount(Site_Url) by UserId, ClientIP
| where Shares >= 20
| project TimeGenerated, UserId, ClientIP, Shares, Files, Sites
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved external-collaboration projects must use expiring links and be registered by the SharePoint governance team.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
