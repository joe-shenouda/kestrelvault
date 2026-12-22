# [KV-PE-034] Org-Wide Exchange Transport Rule Copying Mail Externally

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1114.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Org-Wide Exchange Transport Rule Copying Mail Externally. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation has_any ("New-TransportRule", "Set-TransportRule")
| where Parameters has_any ("BlindCopyTo", "Bcc", "CopyTo", "RedirectMessageTo", "ForwardAsAttachmentTo", "SendTo")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters, MailboxOwnerUPN
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved journaling and compliance transport rules need an Exchange change record and an internal destination.

## Analyst Triage Steps
1. Compare the org-wide exchange transport rule copying mail externally change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
