# [KV-PE-050] Suspicious Graph Change Notification Subscription on Mailbox

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Suspicious Graph Change Notification Subscription on Mailbox. The rule analyzes MicrosoftGraphActivityLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Graph Activity Logs
- **Tables:** `MicrosoftGraphActivityLogs`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1h)
| where RequestMethod =~ "POST"
| where RequestUri has_any ("/subscriptions", "/changeNotifications")
| where Scopes has_any ("Mail.Read", "Mail.ReadWrite", "Mail.Send")
| project TimeGenerated, UserId, IPAddress, AppId, RequestUri, Scopes, ResponseStatusCode
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved mail notification applications require Mail.Read application permissions and must be registered by the platform team.

## Analyst Triage Steps
1. Compare the suspicious graph change notification subscription on mailbox change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
