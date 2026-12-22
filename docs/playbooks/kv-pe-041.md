# [KV-PE-041] External or Unexpected User Added as SharePoint Site Admin

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for External or Unexpected User Added as SharePoint Site Admin using OfficeActivity (MITRE ATT&CK T1098.003), correlating Account (UserId); IP (ClientIP); URL (Site_Url).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`, URL:Url -> `Site_Url`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "SharePoint"
| where Operation has_any ("SiteCollectionAdmin", "SiteCollectionAdminAdded", "SetSiteCollectionAdmin")
| where Parameters has_any ("Admin", "Site Admin", "External", "Guest", "#EXT#@")
| project TimeGenerated, UserId, ClientIP, Operation, Site_Url, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Site collection administration must be granted to named employees through the SharePoint governance process.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP, Site_Url to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
