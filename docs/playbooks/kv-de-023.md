# [KV-DE-023] Microsoft 365 Unified Audit Logging Disabled

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Microsoft 365 Unified Audit Logging Disabled. Analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where Operation has_any ("Set-AdminAuditLogConfig", "Set-OrganizationConfig")
| where Parameters has "UnifiedAuditLogIngestionEnabled"
| where Parameters has_any ("false", "$false", "Disabled", "disabled", "False")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching microsoft 365 unified audit logging disabled and record every approved exception in change control.

## Analyst Triage Steps
1. Confirm whether the microsoft 365 unified audit logging disabled change was approved and verify which security control, sensor, or policy was altered.
2. Compare the mapped actor, host, and process lineage with recent administrative activity and audit-pipeline health.

## Containment Steps
1. Restore the tampered protection, logging, or policy setting tied to microsoft 365 unified audit logging disabled and verify enforcement from the management plane.
2. Isolate the responsible host or suspend the actor, preserve volatile evidence, and review the change for wider tampering.
