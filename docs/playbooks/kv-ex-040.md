# [KV-EX-040] User Sending Unusual Volume of Large External Attachments

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1566.001, T1048.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
User Sending Unusual Volume of Large External Attachments. Analyzes EmailEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Attachments = count(), LargeMessages = dcount(NetworkMessageId), TotalBytes = sum(FileSize) by SenderAddress
| where Attachments >= 10 or TotalBytes >= 100000000
| project TimeGenerated = now(), SenderAddress, Attachments, LargeMessages, TotalBytes
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved bulk senders and data-room exports require a named service account and documented recipient list.

## Analyst Triage Steps
1. Review the delivered message or click tied to user sending unusual volume of large external attachments for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the user sending unusual volume of large external attachments lure.
