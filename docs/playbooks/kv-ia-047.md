# [KV-IA-047] External Federated Account Messaging Multiple Internal Users

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
External Federated Account Messaging Multiple Internal Users. The rule analyzes MessageEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Messages = count(), Threads = dcount(ThreadId), DistinctRecipients = dcount(Recipients) by SenderEmailAddress
| where DistinctRecipients >= 3 or Messages >= 5
| project TimeGenerated = now(), SenderEmailAddress, Messages, Threads, DistinctRecipients
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Partner federated domains with approved mass communications need a documented exception and named owner.

## Analyst Triage Steps
1. Verify with the account owner whether the external federated account messaging multiple internal users activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to external federated account messaging multiple internal users.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with external federated account messaging multiple internal users, and block confirmed malicious infrastructure.
