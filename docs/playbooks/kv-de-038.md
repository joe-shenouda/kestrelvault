# [KV-DE-038] Purview Data Loss Prevention Policy Disabled

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Purview Data Loss Prevention Policy Disabled. Analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where Operation has_any ("DlpCompliancePolicy", "DlpComplianceRule", "DLP", "Set-DlpCompliancePolicy", "Remove-DlpCompliancePolicy")
| where Operation has_any ("Remove", "Delete", "Disable") or Parameters has_any ("Disabled", "false", "$false", "Disable", "\"Mode\":\"Disable\"")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** DLP policy changes require compliance approval and must be linked to a documented policy exception.

## Analyst Triage Steps
1. Compare the purview data loss prevention policy disabled control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to purview data loss prevention policy disabled, then verify logging and alerts remain enabled.
