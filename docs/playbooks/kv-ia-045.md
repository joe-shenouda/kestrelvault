# [KV-IA-045] Inbound HTML or SVG Attachment Delivered From First-Time Sender

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Inbound HTML or SVG Attachment Delivered From First-Time Sender. The rule analyzes EmailAttachmentInfo telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailAttachmentInfo`
- **Entity mappings:** Account:FullName -> `RecipientEmailAddress`, FileHash:SHA256 -> `SHA256`

## Detection Query (KQL)
```kql
EmailAttachmentInfo
| where Timestamp > ago(1h)
| where FileName endswith ".html" or FileName endswith ".htm" or FileName endswith ".svg"
| where isnotempty(SenderFromAddress)
| project Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, FileName, FileType, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching inbound html or svg attachment delivered from first-time sender and record every approved exception in change control.

## Analyst Triage Steps
1. Review the delivered message or click tied to inbound html or svg attachment delivered from first-time sender for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the inbound html or svg attachment delivered from first-time sender lure.
