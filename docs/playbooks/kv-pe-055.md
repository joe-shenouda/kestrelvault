# [KV-PE-055] Automated Sweep Rule Moving Security Alerts to Deleted Items

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1114.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Automated Sweep Rule Moving Security Alerts to Deleted Items. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation in~ ("New-SweepRule", "Set-SweepRule", "New-InboxRule", "Set-InboxRule")
| where Parameters has_any ("SweepRule", "DeleteMessage", "Deleted Items", "MoveToFolder", "Security", "Phish", "Alert")
| where Parameters has "Delete" or Parameters has "Deleted Items"
| project TimeGenerated, UserId, ClientIP, Operation, MailboxOwnerUPN, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved retention sweeps must be implemented through retention policy, never user-created rules moving alerts to Deleted Items.

## Analyst Triage Steps
1. Compare the automated sweep rule moving security alerts to deleted items change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
