# [KV-DE-031] Bulk Dismissal of High-Severity Defender Cloud Alerts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Dismissal of High-Severity Defender Cloud Alerts. Analyzes SecurityAlert telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Sentinel
- **Tables:** `SecurityAlert`
- **Entity mappings:** CloudApplication:AppId -> `ProductName`

## Detection Query (KQL)
```kql
SecurityAlert
| where TimeGenerated > ago(1h)
| where Status =~ "Dismissed" and AlertSeverity in~ ("High", "Critical")
| summarize DismissedAlerts = count(), Rules = dcount(AlertName), Entities = dcount(CompromisedEntity) by ProductName
| where DismissedAlerts >= 5
| project TimeGenerated = now(), ProductName, DismissedAlerts, Rules, Entities
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Bulk alert triage must use documented suppression workflows instead of dismissing high-severity alerts.

## Analyst Triage Steps
1. Confirm whether the bulk dismissal of high-severity defender cloud alerts change was approved and verify which security control, sensor, or policy was altered.
2. Compare the mapped actor, host, and process lineage with recent administrative activity and audit-pipeline health.

## Containment Steps
1. Restore the tampered protection, logging, or policy setting tied to bulk dismissal of high-severity defender cloud alerts and verify enforcement from the management plane.
2. Isolate the responsible host or suspend the actor, preserve volatile evidence, and review the change for wider tampering.
