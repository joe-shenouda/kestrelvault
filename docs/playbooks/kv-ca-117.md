# [KV-CA-117] Anomalous Mailbox Search Targeting Password and VPN Terms

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1114.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Anomalous Mailbox Search Targeting Password and VPN Terms. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where OfficeWorkload =~ "Exchange"
| where Operation in~ ("SearchQuery", "Search", "MailItemsAccessed")
| where Parameters has_any ("password", "passwd", "vpn", "credential", "secret", "passphrase", "token")
| summarize Searches = count(), DistinctQueries = dcount(Parameters) by UserId, ClientIP
| where Searches >= 3
| project TimeGenerated = now(), UserId, ClientIP, Searches, DistinctQueries
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Security and eDiscovery mailbox searches require a documented case number before an exception is applied.

## Analyst Triage Steps
1. Compare the anomalous mailbox search targeting password and vpn terms change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
