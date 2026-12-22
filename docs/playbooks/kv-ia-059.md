# [KV-IA-059] Internal Mailbox Sending Burst of Identical External URLs

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Internal Mailbox Sending Burst of Identical External URLs. The rule analyzes EmailEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailEvents`, `EmailUrlInfo`
- **Entity mappings:** Account:FullName -> `SenderFromAddress`, URL:Url -> `Url`

## Detection Query (KQL)
```kql
let InternalSenders = EmailEvents
| where Timestamp > ago(1h)
| where EmailDirection in~ ("Outbound", "Intra-org")
| project EmailTime = Timestamp, NetworkMessageId, SenderFromAddress, RecipientEmailAddress;
EmailUrlInfo
| where Timestamp > ago(1h)
| where UrlLocation has "Body"
| join kind=inner (InternalSenders) on NetworkMessageId
| summarize Messages = count(), Recipients = dcount(RecipientEmailAddress), SampleRecipient = any(RecipientEmailAddress) by SenderFromAddress, Url
| where Messages >= 10
| project TimeGenerated = now(), SenderFromAddress, SampleRecipient, Url, Messages, Recipients
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude approved bulk-mail senders and marketing automation mailboxes listed in kv_approved_automation.

## Analyst Triage Steps
1. Compare the internal mailbox sending burst of identical external urls change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
