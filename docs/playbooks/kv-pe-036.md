# [KV-PE-036] Power Automate Flow Created Exporting Mail or Files Externally

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1114.003, T1567
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Identifies newly created or modified Power Automate flows using HTTP or external mail connectors.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload =~ "MicrosoftFlow"
| where Operation in~ ("CreateFlow", "EditFlow")
| where tostring(Parameters) has_any ("shared_office365", "shared_onedriveforbusiness", "Http")
| project TimeGenerated, UserId, ClientIP, Operation, OfficeObjectId
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude sanctioned Power Platform developer accounts via watchlist.

## Analyst Triage Steps
1. Inspect the flow definition in Power Platform Admin Center for external destination URLs.

## Containment Steps
1. Disable the flow and review the owner's recent sign-in activity.
