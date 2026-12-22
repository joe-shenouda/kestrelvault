# [KV-IA-058] Inbound Phishing Hosted on Public Form or Note SaaS Platforms

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Inbound Phishing Hosted on Public Form or Note SaaS Platforms using EmailEvents, EmailUrlInfo (MITRE ATT&CK T1566.002), correlating Account (RecipientEmailAddress); URL (Url).

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailEvents`, `EmailUrlInfo`
- **Entity mappings:** Account:FullName -> `RecipientEmailAddress`, URL:Url -> `Url`

## Detection Query (KQL)
```kql
let InboundMail = EmailEvents
| where Timestamp > ago(1h) and EmailDirection =~ "Inbound"
| project EmailTime = Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject;
EmailUrlInfo
| where Timestamp > ago(1h)
| where UrlDomain has_any ("forms.office.com", "forms.gle", "docs.google.com", "typeform.com", "jotform.com", "notion.site", "airtable.com", "smartsheet.com", "canva.com")
| join kind=inner (InboundMail) on NetworkMessageId
| project TimeGenerated = Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, Url, UrlDomain, UrlLocation
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching inbound phishing hosted on public form or note saas platforms and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering EmailEvents, EmailUrlInfo record(s) and pivot on RecipientEmailAddress, Url to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting EmailEvents, EmailUrlInfo evidence for incident response, and add vetted exclusions only after owner sign-off.
