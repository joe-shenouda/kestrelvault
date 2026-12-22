# [KV-IA-045] Inbound HTML or SVG Attachment Delivered From First-Time Sender

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Inbound HTML or SVG Attachment Delivered From First-Time Sender using EmailAttachmentInfo (MITRE ATT&CK T1566.001), correlating Account (RecipientEmailAddress); FileHash (SHA256).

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
1. Inspect the triggering EmailAttachmentInfo record(s) and pivot on RecipientEmailAddress, SHA256 to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting EmailAttachmentInfo evidence for incident response, and add vetted exclusions only after owner sign-off.
