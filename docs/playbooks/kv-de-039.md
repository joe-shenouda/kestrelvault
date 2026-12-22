# [KV-DE-039] Mailbox or SharePoint Retention Policy Shortened

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Mailbox or SharePoint Retention Policy Shortened. Analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where Operation has_any ("RetentionCompliancePolicy", "RetentionComplianceRule", "RetentionPolicy", "Set-RetentionPolicy", "Set-Mailbox")
| where Parameters has_any ("RetentionDuration", "RetentionPeriod", "RetentionDays", "ageLimit", "RetentionAction", "Delete", "Remove-Retention")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Retention changes require legal-hold review and must not shorten retention below the compliance baseline.

## Analyst Triage Steps
1. Compare the mailbox or sharepoint retention policy shortened change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
