# [KV-PE-046] New Exchange Inbound or Outbound Mail Connector Created

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
New Exchange Inbound or Outbound Mail Connector Created. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Compare the new exchange inbound or outbound mail connector created change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
