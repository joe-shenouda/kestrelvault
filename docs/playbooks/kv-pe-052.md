# [KV-PE-052] Tenant SharePoint External Sharing Restrictions Weakened

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Tenant SharePoint External Sharing Restrictions Weakened. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where Operation has_any ("Set-SPOTenant", "TenantSharing", "SharingCapability", "Set-SPOTenantSyncClientRestriction")
| where Parameters has_any ("SharingCapability", "ExternalUserSharingOnly", "Anyone", "Anonymous", "ExternalUserAndGuestSharing")
| project TimeGenerated, UserId, Operation, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Tenant external sharing changes require security leadership approval and a documented data classification review.

## Analyst Triage Steps
1. Compare the tenant sharepoint external sharing restrictions weakened change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
