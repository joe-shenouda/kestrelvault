# [KV-PE-053] External Guest Added to Sensitive Private Teams Channel

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
External Guest Added to Sensitive Private Teams Channel. The rule analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where OfficeWorkload in~ ("MicrosoftTeams", "Teams")
| where Operation has_any ("MemberAdded", "AddMember", "ChannelMemberAdded", "AddedToChannel")
| where Parameters has_any ("#EXT#@", "Guest", "External") or tostring(Event_Data) has_any ("Guest", "#EXT#@")
| project TimeGenerated, UserId, ClientIP, Operation, TeamName, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** External guests in private channels require team-owner approval and must be removed when the engagement ends.

## Analyst Triage Steps
1. Compare the external guest added to sensitive private teams channel change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
