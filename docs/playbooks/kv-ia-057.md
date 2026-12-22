# [KV-IA-057] Inbound Email Abusing Trusted Domain Open Redirect

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Inbound Email Abusing Trusted Domain Open Redirect. The rule analyzes EmailEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the delivered message or click tied to inbound email abusing trusted domain open redirect for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the inbound email abusing trusted domain open redirect lure.
