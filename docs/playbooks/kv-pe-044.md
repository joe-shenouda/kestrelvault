# [KV-PE-044] Unapproved Teams Incoming or Outgoing Webhook Configured

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unapproved Teams Incoming or Outgoing Webhook Configured. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where OfficeWorkload in~ ("MicrosoftTeams", "Teams")
| where Operation has_any ("Connector", "Webhook", "IncomingWebhook", "OutgoingWebhook")
| project TimeGenerated, UserId, ClientIP, Operation, TeamName, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Incoming and outgoing webhooks require messaging-team approval and must not post to external endpoints.

## Analyst Triage Steps
1. Compare the unapproved teams incoming or outgoing webhook configured change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
