# [KV-IA-044] Multi-Recipient Inbound Campaign With Embedded Image Lures

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Multi-Recipient Inbound Campaign With Embedded Image Lures. The rule analyzes EmailEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Recipients = dcount(RecipientEmailAddress), Attachments = max(AttachmentCount), SampleSubject = any(Subject), SampleUser = any(RecipientEmailAddress) by SenderFromAddress
| where Recipients >= 10
| project TimeGenerated = now(), SenderFromAddress, SampleUser, SampleSubject, Recipients, Attachments
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude approved bulk-sender domains and internal marketing platforms after confirming sender ownership.

## Analyst Triage Steps
1. Review the multi-recipient inbound campaign with embedded image lures alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate multi-recipient inbound campaign with embedded image lures and determine scope.

## Containment Steps
1. Contain the affected entity associated with multi-recipient inbound campaign with embedded image lures using the least disruptive control and preserve evidence.
2. Remediate the root cause for multi-recipient inbound campaign with embedded image lures, rotate exposed credentials, and document the validation outcome.
