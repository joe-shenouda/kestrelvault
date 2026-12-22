# [KV-EX-008] Bulk Mailbox Export or PST Creation in Exchange

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1114.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Mailbox Export or PST Creation in Exchange. Analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation has_any ("Export", "New-MailboxExportRequest", "MailboxExport", "New-MailboxSearch")
| where Parameters has_any ("FilePath", "TargetMailbox", "Export", "PST", "eDiscovery")
| summarize Requests = count(), Mailboxes = dcount(MailboxOwnerUPN) by UserId, ClientIP
| project TimeGenerated = now(), UserId, ClientIP, Requests, Mailboxes
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Legal-hold exports require compliance case approval and must target an approved evidence storage location.

## Analyst Triage Steps
1. Compare the bulk mailbox export or pst creation in exchange change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
