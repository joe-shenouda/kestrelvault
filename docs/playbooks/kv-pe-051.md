# [KV-PE-051] Unapproved AI Agent Published With Broad Data Connectors

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unapproved AI Agent Published With Broad Data Connectors. The rule analyzes PowerPlatformAdminActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Power Platform
- **Tables:** `PowerPlatformAdminActivity`
- **Entity mappings:** Account:FullName -> `ActorName`

## Detection Query (KQL)
```kql
PowerPlatformAdminActivity
| where TimeGenerated > ago(1h)
| where EventOriginalType has_any ("Bot", "Copilot", "Agent", "Publish", "CreateBot", "PublishBot")
| where tostring(PropertyCollection) has_any ("DirectLine", "WebChat", "Teams", "SharePoint", "Dataverse", "OAuth")
| project TimeGenerated, ActorName, EnvironmentId, EventOriginalType, EventResult, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Copilot Studio agents require data-loss-prevention review and an approved connector allow-list before publication.

## Analyst Triage Steps
1. Review the unapproved ai agent published with broad data connectors alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate unapproved ai agent published with broad data connectors and determine scope.

## Containment Steps
1. Contain the affected entity associated with unapproved ai agent published with broad data connectors using the least disruptive control and preserve evidence.
2. Remediate the root cause for unapproved ai agent published with broad data connectors, rotate exposed credentials, and document the validation outcome.
