# [KV-PE-045] Custom Teams Application Sideloaded Outside Catalog

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1176
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Custom Teams Application Sideloaded Outside Catalog. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where OfficeWorkload in~ ("MicrosoftTeams", "Teams")
| where Operation has_any ("AppInstalled", "AppUploaded", "CustomApp", "Sideload", "AppAdded")
| where Parameters has_any ("Custom", "Sideload", "Upload", "OutsideCatalog")
| project TimeGenerated, UserId, ClientIP, Operation, TeamName, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Teams custom app uploads are disabled by policy; approved apps must be published through the tenant app catalog.

## Analyst Triage Steps
1. Compare the custom teams application sideloaded outside catalog change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
