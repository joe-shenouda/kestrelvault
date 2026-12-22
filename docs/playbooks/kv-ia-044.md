# [KV-IA-044] Multi-Recipient Inbound Campaign With Embedded Image Lures

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Multi-Recipient Inbound Campaign With Embedded Image Lures using EmailEvents (MITRE ATT&CK T1566.002), correlating Account (SampleUser).

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailEvents`
- **Entity mappings:** Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
EmailEvents
| where Timestamp > ago(1h)
| where EmailDirection =~ "Inbound"
| where AttachmentCount > 0
| where isnotempty(SenderFromAddress)
| summarize TimeGenerated = max(Timestamp), Recipients = dcount(RecipientEmailAddress), Attachments = max(AttachmentCount), SampleSubject = any(Subject), SampleUser = any(RecipientEmailAddress) by SenderFromAddress
| where Recipients >= 10
| project TimeGenerated, SenderFromAddress, SampleUser, SampleSubject, Recipients, Attachments
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude approved bulk-sender domains and internal marketing platforms after confirming sender ownership.

## Analyst Triage Steps
1. Inspect the triggering EmailEvents record(s) and pivot on SampleUser to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting EmailEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
