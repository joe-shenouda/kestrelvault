# [KV-EX-008] Bulk Mailbox Export or PST Creation in Exchange

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1114.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for Bulk Mailbox Export or PST Creation in Exchange using OfficeActivity (MITRE ATT&CK T1114.002), correlating Account (UserId); IP (ClientIP).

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
| summarize TimeGenerated = max(TimeGenerated), Requests = count(), Mailboxes = dcount(MailboxOwnerUPN) by UserId, ClientIP
| project TimeGenerated, UserId, ClientIP, Requests, Mailboxes
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Legal-hold exports require compliance case approval and must target an approved evidence storage location.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
