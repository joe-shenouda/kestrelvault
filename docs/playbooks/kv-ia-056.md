# [KV-IA-056] Password-Protected Archive Attachment From Rare Sender

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Password-Protected Archive Attachment From Rare Sender. The rule analyzes EmailEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailAttachmentInfo`, `EmailEvents`
- **Entity mappings:** Account:FullName -> `RecipientEmailAddress`, FileHash:SHA256 -> `SHA256`

## Detection Query (KQL)
```kql
let InboundMail = EmailEvents
| where Timestamp > ago(1h) and EmailDirection =~ "Inbound"
| project EmailTime = Timestamp, NetworkMessageId, EmailSubject = Subject, RecipientEmailAddress, SenderFromAddress;
EmailAttachmentInfo
| where Timestamp > ago(1h)
| where FileName endswith ".zip" or FileName endswith ".7z" or FileName endswith ".rar" or FileName endswith ".iso"
| join kind=inner (InboundMail) on NetworkMessageId
| project TimeGenerated = Timestamp, RecipientEmailAddress, SenderFromAddress, EmailSubject, FileName, FileType, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching password-protected archive attachment from rare sender and record every approved exception in change control.

## Analyst Triage Steps
1. Review the delivered message or click tied to password-protected archive attachment from rare sender for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the password-protected archive attachment from rare sender lure.
