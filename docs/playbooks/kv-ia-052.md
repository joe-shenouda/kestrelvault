# [KV-IA-052] External Calendar Invitation Embedding Credential Harvest URL

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
External Calendar Invitation Embedding Credential Harvest URL. The rule analyzes EmailEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailEvents`, `EmailUrlInfo`
- **Entity mappings:** Account:FullName -> `RecipientEmailAddress`, URL:Url -> `Url`

## Detection Query (KQL)
```kql
let CalendarInvites = EmailEvents
| where Timestamp > ago(1h) and EmailDirection =~ "Inbound"
| where Subject has_any ("Invitation:", "Updated invitation:", "Accepted:", "Tentative:", "Canceled:", "New time proposed:")
| where UrlCount > 0
| project EmailTime = Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject;
EmailUrlInfo
| where Timestamp > ago(1h)
| join kind=inner (CalendarInvites) on NetworkMessageId
| project TimeGenerated = Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, Url, UrlDomain, UrlLocation
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching external calendar invitation embedding credential harvest url and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the external calendar invitation embedding credential harvest url activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to external calendar invitation embedding credential harvest url.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with external calendar invitation embedding credential harvest url, and block confirmed malicious infrastructure.
