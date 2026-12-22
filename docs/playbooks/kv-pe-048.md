# [KV-PE-048] Mailbox Audit Logging Disabled or Bypassed for User

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1562.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Mailbox Audit Logging Disabled or Bypassed for User. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation =~ "Set-Mailbox"
| where Parameters has_any ("AuditEnabled", "AuditBypassEnabled", "BypassAudit")
| where Parameters has_any ("false", "False", "$false", "Disabled", "0")
| project TimeGenerated, UserId, ClientIP, Operation, MailboxOwnerUPN, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Mailbox audit bypass is prohibited; only Microsoft support with documented approval may temporarily change audit settings.

## Analyst Triage Steps
1. Compare the mailbox audit logging disabled or bypassed for user change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
