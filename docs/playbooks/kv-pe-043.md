# [KV-PE-043] Persistent Anonymous Sharing Link Created on Sensitive Folder

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Persistent Anonymous Sharing Link Created on Sensitive Folder using OfficeActivity (MITRE ATT&CK T1098), correlating Account (UserId); IP (ClientIP); URL (Site_Url).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`, URL:Url -> `Site_Url`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where OfficeWorkload in~ ("SharePoint", "OneDrive")
| where Operation has_any ("AnonymousLinkCreated", "SharingLinkCreated", "AddedToSecureLink", "SharingSet")
| where Parameters has_any ("Anonymous", "Anyone", "External") or tostring(Event_Data) has_any ("Anonymous", "Anyone", "External")
| project TimeGenerated, UserId, ClientIP, Operation, OfficeObjectId, Site_Url, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Anonymous links are disabled for sensitive sites; approved external sharing must use expiring, audited links.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP, Site_Url to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
