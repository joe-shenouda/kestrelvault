# [KV-IA-060] Callback Phishing Invoice Lure Delivered to Finance Users

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Callback Phishing Invoice Lure Delivered to Finance Users. The rule analyzes EmailEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the delivered message or click tied to callback phishing invoice lure delivered to finance users for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the callback phishing invoice lure delivered to finance users lure.
