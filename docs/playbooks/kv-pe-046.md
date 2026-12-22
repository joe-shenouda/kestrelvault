# [KV-PE-046] New Exchange Inbound or Outbound Mail Connector Created

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for New Exchange Inbound or Outbound Mail Connector Created using OfficeActivity (MITRE ATT&CK T1098), correlating Account (UserId); IP (ClientIP).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation has_any ("New-InboundConnector", "New-OutboundConnector", "Set-InboundConnector", "Set-OutboundConnector")
| where Parameters has_any ("SmartHosts", "SenderDomains", "RestrictDomainsToIPAddresses", "RequireTLS", "Connector")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exchange mail connectors must be restricted to approved smart hosts with TLS enforced and a documented business owner.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
