# [KV-PE-037] Unapproved Outlook Web Add-In Installed Across Mailboxes

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1137.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unapproved Outlook Web Add-In Installed Across Mailboxes. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation has_any ("New-App", "Set-App", "Install-App", "Add-In")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters, MailboxOwnerUPN
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Outlook add-ins must be deployed centrally from the integrated apps catalog and approved by the messaging team.

## Analyst Triage Steps
1. Compare the unapproved outlook web add-in installed across mailboxes change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
