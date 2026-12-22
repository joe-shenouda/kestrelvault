# [KV-IA-060] Callback Phishing Invoice Lure Delivered to Finance Users

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Callback Phishing Invoice Lure Delivered to Finance Users using EmailEvents (MITRE ATT&CK T1566.002), correlating Account (RecipientEmailAddress).

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailEvents`
- **Entity mappings:** Account:FullName -> `RecipientEmailAddress`

## Detection Query (KQL)
```kql
EmailEvents
| where Timestamp > ago(1h)
| where EmailDirection =~ "Inbound"
| where Subject has_any ("Invoice", "Payment", "Billing", "Remittance", "Purchase Order", "Statement")
| where AttachmentCount > 0 or UrlCount > 0
| project Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, SenderFromDomain, Subject, AttachmentCount, UrlCount, ThreatTypes
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching callback phishing invoice lure delivered to finance users and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering EmailEvents record(s) and pivot on RecipientEmailAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting EmailEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
