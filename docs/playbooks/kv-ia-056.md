# [KV-IA-056] Password-Protected Archive Attachment From Rare Sender

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Password-Protected Archive Attachment From Rare Sender using EmailAttachmentInfo, EmailEvents (MITRE ATT&CK T1566.001), correlating Account (RecipientEmailAddress); FileHash (SHA256).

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
1. Inspect the triggering EmailAttachmentInfo, EmailEvents record(s) and pivot on RecipientEmailAddress, SHA256 to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting EmailAttachmentInfo, EmailEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
