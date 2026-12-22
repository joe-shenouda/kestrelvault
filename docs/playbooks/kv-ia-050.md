# [KV-IA-050] Thread Hijacking Reply From Compromised Partner Domain

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Thread Hijacking Reply From Compromised Partner Domain. The rule analyzes EmailEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailEvents`
- **Entity mappings:** Account:FullName -> `RecipientEmailAddress`

## Detection Query (KQL)
```kql
EmailEvents
| where Timestamp > ago(1h)
| where EmailDirection =~ "Inbound"
| where Subject matches regex @"(?i)^(re|fw|fwd):"
| where UrlCount > 0 or AttachmentCount > 0
| where ThreatTypes has_any ("Phish", "Malware") or DetectionMethods has_any ("Phish", "Spoof")
| project Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, SenderFromDomain, Subject, UrlCount, AttachmentCount, ThreatTypes
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching thread hijacking reply from compromised partner domain and record every approved exception in change control.

## Analyst Triage Steps
1. Review the delivered message or click tied to thread hijacking reply from compromised partner domain for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the thread hijacking reply from compromised partner domain lure.
