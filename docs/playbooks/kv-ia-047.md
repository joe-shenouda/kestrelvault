# [KV-IA-047] External Federated Account Messaging Multiple Internal Users

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for External Federated Account Messaging Multiple Internal Users using MessageEvents (MITRE ATT&CK T1566.002), correlating Account (SenderEmailAddress).

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `MessageEvents`
- **Entity mappings:** Account:FullName -> `SenderEmailAddress`

## Detection Query (KQL)
```kql
MessageEvents
| where Timestamp > ago(1h)
| where IsExternalThread == true and IsOwnedThread == false
| extend Recipients = tostring(RecipientDetails)
| summarize TimeGenerated = max(Timestamp), Messages = count(), Threads = dcount(ThreadId), DistinctRecipients = dcount(Recipients) by SenderEmailAddress
| where DistinctRecipients >= 3 or Messages >= 5
| project TimeGenerated, SenderEmailAddress, Messages, Threads, DistinctRecipients
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Partner federated domains with approved mass communications need a documented exception and named owner.

## Analyst Triage Steps
1. Inspect the triggering MessageEvents record(s) and pivot on SenderEmailAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting MessageEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
