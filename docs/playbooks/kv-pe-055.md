# [KV-PE-055] Automated Sweep Rule Moving Security Alerts to Deleted Items

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1114.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Automated Sweep Rule Moving Security Alerts to Deleted Items using OfficeActivity (MITRE ATT&CK T1114.003), correlating Account (UserId); IP (ClientIP).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation in~ ("New-SweepRule", "Set-SweepRule", "New-InboxRule", "Set-InboxRule")
| where Parameters has_any ("SweepRule", "DeleteMessage", "Deleted Items", "MoveToFolder", "Security", "Phish", "Alert")
| where Parameters has "Delete" or Parameters has "Deleted Items"
| project TimeGenerated, UserId, ClientIP, Operation, MailboxOwnerUPN, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved retention sweeps must be implemented through retention policy, never user-created rules moving alerts to Deleted Items.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
