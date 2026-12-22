# [KV-IA-054] E-Signature Impersonation Mail Delivering Non-Standard Domain

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for E-Signature Impersonation Mail Delivering Non-Standard Domain using EmailEvents (MITRE ATT&CK T1566.002), correlating Account (RecipientEmailAddress).

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailEvents`
- **Entity mappings:** Account:FullName -> `RecipientEmailAddress`

## Detection Query (KQL)
```kql
EmailEvents
| where Timestamp > ago(1h)
| where EmailDirection =~ "Inbound"
| where SenderDisplayName has_any ("DocuSign", "Adobe Sign", "HelloSign", "Dropbox Sign")
| where SenderFromDomain !in~ ("docusign.net", "docusign.com", "echosign.com", "adobesign.com", "hellosign.com", "dropbox.com", "docusign.fr", "docusign.co.uk")
| project Timestamp, NetworkMessageId, RecipientEmailAddress, SenderDisplayName, SenderFromAddress, SenderFromDomain, Subject, UrlCount, ThreatTypes
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Add regional DocuSign sending domains to the query only after verifying them against the vendor's published list.

## Analyst Triage Steps
1. Inspect the triggering EmailEvents record(s) and pivot on RecipientEmailAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting EmailEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
