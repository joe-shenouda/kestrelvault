# [KV-EX-039] Single User Sharing Bulk Files With External Domains

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Single User Sharing Bulk Files With External Domains. Analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Shares = count(), Files = dcount(OfficeObjectId), Sites = dcount(Site_Url) by UserId, ClientIP
| where Shares >= 20
| project TimeGenerated = now(), UserId, ClientIP, Shares, Files, Sites
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved external-collaboration projects must use expiring links and be registered by the SharePoint governance team.

## Analyst Triage Steps
1. Validate the single user sharing bulk files with external domains directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
