# [KV-IA-057] Inbound Email Abusing Trusted Domain Open Redirect

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Inbound Email Abusing Trusted Domain Open Redirect using EmailEvents, EmailUrlInfo (MITRE ATT&CK T1566.002), correlating Account (RecipientEmailAddress); URL (Url).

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
| where UrlDomain has_any ("microsoft.com", "google.com", "adobe.com", "amazon.com", "linkedin.com", "github.com")
| where Url has_any ("redirect", "returnurl", "url=", "next=", "continue=")
| join kind=inner (InboundMail) on NetworkMessageId
| project TimeGenerated = Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, Url, UrlDomain, UrlLocation
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Suppress documented marketing redirect domains in the approved URL allow-list with their business owner.

## Analyst Triage Steps
1. Inspect the triggering EmailEvents, EmailUrlInfo record(s) and pivot on RecipientEmailAddress, Url to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting EmailEvents, EmailUrlInfo evidence for incident response, and add vetted exclusions only after owner sign-off.
