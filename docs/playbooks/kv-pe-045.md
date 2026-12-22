# [KV-PE-045] Custom Teams Application Sideloaded Outside Catalog

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1176
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Custom Teams Application Sideloaded Outside Catalog using OfficeActivity (MITRE ATT&CK T1176), correlating Account (UserId); IP (ClientIP).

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
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
