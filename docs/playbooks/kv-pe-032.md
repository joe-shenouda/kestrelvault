# [KV-PE-032] FullAccess or SendAs Mailbox Delegation Added

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Detects Exchange Online delegation changes granting FullAccess or SendAs permissions on a mailbox.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation in~ ("Add-MailboxPermission", "Add-RecipientPermission")
| where Parameters has_any ("FullAccess", "SendAs")
| project TimeGenerated, UserId, ClientIP, Operation, OfficeObjectId, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude authorized helpdesk provisioning accounts when modifying shared mailboxes.

## Analyst Triage Steps
1. Verify whether the target mailbox belongs to an executive or finance role.

## Containment Steps
1. Remove unauthorized mailbox permissions and review recent MailItemsAccessed logs.
