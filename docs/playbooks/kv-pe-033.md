# [KV-PE-033] Mailbox Forwarding Address Set to External Domain

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1114.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Detects Set-Mailbox commands configuring SMTP forwarding to an external address.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation =~ "Set-Mailbox"
| where Parameters has_any ("ForwardingSmtpAddress", "ForwardingAddress")
| project TimeGenerated, UserId, ClientIP, OfficeObjectId, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Suppress verified forwarding configurations to approved partner domains.

## Analyst Triage Steps
1. Extract the target SMTP address from Parameters and verify authorization with the mailbox owner.

## Containment Steps
1. Clear the forwarding address and revoke active user tokens.
