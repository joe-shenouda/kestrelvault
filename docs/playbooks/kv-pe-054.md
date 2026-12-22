# [KV-PE-054] Exchange Journaling Rule Added Routing Copy Externally

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1114.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Exchange Journaling Rule Added Routing Copy Externally. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation has_any ("New-JournalRule", "Set-JournalRule", "Enable-JournalRule")
| where Parameters has_any ("JournalEmailAddress", "Recipient", "JournalRule", "Scope")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Journaling rules require legal-hold approval and must target an approved compliance archive address.

## Analyst Triage Steps
1. Compare the exchange journaling rule added routing copy externally change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
