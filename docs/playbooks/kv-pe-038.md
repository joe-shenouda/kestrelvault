# [KV-PE-038] Exchange Application Access Policy Modified or Removed

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Exchange Application Access Policy Modified or Removed. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h) and OfficeWorkload == "Exchange"
| where Operation has_any ("New-ApplicationAccessPolicy", "Set-ApplicationAccessPolicy", "Remove-ApplicationAccessPolicy")
| where Parameters has_any ("AppId", "PolicyScopeGroupId", "AccessRight", "RestrictAccess")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Application access policy changes require Exchange owner approval and must preserve least-privilege mailbox scoping.

## Analyst Triage Steps
1. Compare the exchange application access policy modified or removed change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
