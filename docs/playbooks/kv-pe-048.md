# [KV-PE-048] Mailbox Audit Logging Disabled or Bypassed for User

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1562.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Mailbox Audit Logging Disabled or Bypassed for User using OfficeActivity (MITRE ATT&CK T1562.008), correlating Account (UserId); IP (ClientIP).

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
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
