# [KV-IA-055] Subscription Mail Bombing Followed by External Support Call

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Subscription Mail Bombing Followed by External Support Call. The rule analyzes EmailEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailEvents`
- **Entity mappings:** Account:FullName -> `RecipientEmailAddress`

## Detection Query (KQL)
```kql
EmailEvents
| where Timestamp > ago(15m)
| where EmailDirection =~ "Inbound"
| summarize Messages = count(), Senders = dcount(SenderFromAddress), Subjects = dcount(Subject), SenderList = make_set(SenderFromAddress, 5) by RecipientEmailAddress
| where Messages >= 20 and Senders >= 5
| project TimeGenerated = now(), RecipientEmailAddress, Messages, Senders, Subjects, SenderList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching subscription mail bombing followed by external support call and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the subscription mail bombing followed by external support call alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the subscription mail bombing followed by external support call event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to subscription mail bombing followed by external support call, then rotate credentials used on the host.
