# [KV-PE-043] Persistent Anonymous Sharing Link Created on Sensitive Folder

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Persistent Anonymous Sharing Link Created on Sensitive Folder. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the persistent anonymous sharing link created on sensitive folder alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate persistent anonymous sharing link created on sensitive folder and determine scope.

## Containment Steps
1. Contain the affected entity associated with persistent anonymous sharing link created on sensitive folder using the least disruptive control and preserve evidence.
2. Remediate the root cause for persistent anonymous sharing link created on sensitive folder, rotate exposed credentials, and document the validation outcome.
