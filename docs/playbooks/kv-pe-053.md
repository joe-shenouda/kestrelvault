# [KV-PE-053] External Guest Added to Sensitive Private Teams Channel

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for External Guest Added to Sensitive Private Teams Channel using OfficeActivity (MITRE ATT&CK T1098), correlating Account (UserId); IP (ClientIP).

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
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
