# [KV-EX-040] User Sending Unusual Volume of Large External Attachments

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1566.001, T1048.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for User Sending Unusual Volume of Large External Attachments using EmailAttachmentInfo, EmailEvents (MITRE ATT&CK T1566.001, T1048.003), correlating Account (SenderAddress).

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailAttachmentInfo`, `EmailEvents`
- **Entity mappings:** Account:FullName -> `SenderAddress`

## Detection Query (KQL)
```kql
let Outbound = EmailEvents
| where Timestamp > ago(1h) and EmailDirection =~ "Outbound" and AttachmentCount > 0
| project EmailTime = Timestamp, NetworkMessageId, SenderAddress = SenderFromAddress;
EmailAttachmentInfo
| where Timestamp > ago(1h) and FileSize >= 5242880
| join kind=inner (Outbound) on NetworkMessageId
| summarize TimeGenerated = max(EmailTime), Attachments = count(), LargeMessages = dcount(NetworkMessageId), TotalBytes = sum(FileSize) by SenderAddress
| where Attachments >= 10 or TotalBytes >= 100000000
| project TimeGenerated, SenderAddress, Attachments, LargeMessages, TotalBytes
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved bulk senders and data-room exports require a named service account and documented recipient list.

## Analyst Triage Steps
1. Inspect the triggering EmailAttachmentInfo, EmailEvents record(s) and pivot on SenderAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting EmailAttachmentInfo, EmailEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
