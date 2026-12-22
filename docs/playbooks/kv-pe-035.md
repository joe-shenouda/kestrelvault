# [KV-PE-035] Mailbox Folder Permissions Expanded to Broad Internal Access

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Mailbox Folder Permissions Expanded to Broad Internal Access. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation in~ ("Add-MailboxFolderPermission", "Set-MailboxFolderPermission")
| where Parameters has_any ("Default", "Anonymous", "Editor", "Owner", "PublishingEditor")
| project TimeGenerated, UserId, ClientIP, Operation, MailboxOwnerUPN, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Delegated assistant access to shared mailboxes must be documented and reviewed; Default or Anonymous access is not allowed.

## Analyst Triage Steps
1. Compare the mailbox folder permissions expanded to broad internal access change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
