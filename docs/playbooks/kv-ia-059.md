# [KV-IA-059] Internal Mailbox Sending Burst of Identical External URLs

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Internal Mailbox Sending Burst of Identical External URLs using EmailEvents, EmailUrlInfo (MITRE ATT&CK T1078), correlating Account (SenderFromAddress); URL (Url).

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailEvents`, `EmailUrlInfo`
- **Entity mappings:** Account:FullName -> `SenderFromAddress`, URL:Url -> `Url`

## Detection Query (KQL)
```kql
let InternalSenders = EmailEvents
| where Timestamp > ago(1h)
| where EmailDirection in~ ("Outbound", "Intra-org")
| project EmailTime = Timestamp, NetworkMessageId, SenderFromAddress, RecipientEmailAddress;
EmailUrlInfo
| where Timestamp > ago(1h)
| where UrlLocation has "Body"
| join kind=inner (InternalSenders) on NetworkMessageId
| summarize TimeGenerated = max(EmailTime), Messages = count(), Recipients = dcount(RecipientEmailAddress), SampleRecipient = any(RecipientEmailAddress) by SenderFromAddress, Url
| where Messages >= 10
| project TimeGenerated, SenderFromAddress, SampleRecipient, Url, Messages, Recipients
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude approved bulk-mail senders and marketing automation mailboxes listed in kv_approved_automation.

## Analyst Triage Steps
1. Inspect the triggering EmailEvents, EmailUrlInfo record(s) and pivot on SenderFromAddress, Url to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting EmailEvents, EmailUrlInfo evidence for incident response, and add vetted exclusions only after owner sign-off.
