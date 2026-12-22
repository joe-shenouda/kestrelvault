# [KV-PE-041] External or Unexpected User Added as SharePoint Site Admin

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
External or Unexpected User Added as SharePoint Site Admin. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Compare the external or unexpected user added as sharepoint site admin change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
