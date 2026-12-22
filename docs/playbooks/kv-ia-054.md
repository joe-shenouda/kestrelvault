# [KV-IA-054] E-Signature Impersonation Mail Delivering Non-Standard Domain

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
E-Signature Impersonation Mail Delivering Non-Standard Domain. The rule analyzes EmailEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Validate the e-signature impersonation mail delivering non-standard domain directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
