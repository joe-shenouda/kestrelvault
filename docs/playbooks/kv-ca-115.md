# [KV-CA-115] High-Volume SharePoint Search Queries for Credential Keywords

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1213
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
High-Volume SharePoint Search Queries for Credential Keywords. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where OfficeWorkload =~ "SharePoint"
| where Operation has_any ("Search", "SearchQuery")
| where Parameters has_any ("password", "passwd", "vpn", "secret", "credential", "token", "connection string")
| summarize Searches = count(), DistinctQueries = dcount(Parameters) by UserId, ClientIP
| where Searches >= 10
| project TimeGenerated = now(), UserId, ClientIP, Searches, DistinctQueries
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Data-loss investigations and eDiscovery queries must be approved and logged by the compliance team.

## Analyst Triage Steps
1. Compare the high-volume sharepoint search queries for credential keywords change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
