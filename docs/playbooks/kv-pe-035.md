# [KV-PE-035] Mailbox Folder Permissions Expanded to Broad Internal Access

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Mailbox Folder Permissions Expanded to Broad Internal Access using OfficeActivity (MITRE ATT&CK T1098.002), correlating Account (UserId); IP (ClientIP).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation in~ ("Add-MailboxFolderPermission", "Set-MailboxFolderPermission")
| where Parameters has_any ("Default", "Anonymous", "Editor", "Owner", "PublishingEditor")
| project TimeGenerated, UserId, ClientIP, Operation, MailboxOwnerUPN, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Delegated assistant access to shared mailboxes must be documented and reviewed; Default or Anonymous access is not allowed.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
