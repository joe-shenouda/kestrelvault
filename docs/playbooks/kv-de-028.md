# [KV-DE-028] Bulk Deletion of Defender Custom Block Indicators

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001, T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Deletion of Defender Custom Block Indicators. Analyzes CloudAppEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender for Cloud Apps
- **Tables:** `CloudAppEvents`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `SourceIP`

## Detection Query (KQL)
```kql
CloudAppEvents
| where Timestamp > ago(1h)
| where ActionType has_any ("DeleteIndicator", "IndicatorDeleted", "RemoveIndicator", "DeleteCustomIndicator", "SetIndicator")
| extend Actor = tostring(AccountObjectId), SourceIP = tostring(IPAddress), ApplicationName = tostring(Application)
| summarize Deletions = count(), Indicators = dcount(ObjectId), Types = dcount(ObjectType) by Actor, SourceIP, ApplicationName
| where Deletions >= 3
| project TimeGenerated = now(), Actor, SourceIP, ApplicationName, Deletions, Indicators, Types
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Register approved threat-intelligence automation accounts in kv_approved_automation before enabling this rule.

## Analyst Triage Steps
1. Confirm whether the bulk deletion of defender custom block indicators change was approved and verify which security control, sensor, or policy was altered.
2. Compare the mapped actor, host, and process lineage with recent administrative activity and audit-pipeline health.

## Containment Steps
1. Restore the tampered protection, logging, or policy setting tied to bulk deletion of defender custom block indicators and verify enforcement from the management plane.
2. Isolate the responsible host or suspend the actor, preserve volatile evidence, and review the change for wider tampering.
