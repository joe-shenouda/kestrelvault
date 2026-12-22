# [KV-PE-050] Suspicious Graph Change Notification Subscription on Mailbox

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Suspicious Graph Change Notification Subscription on Mailbox using MicrosoftGraphActivityLogs (MITRE ATT&CK T1098), correlating Account (UserId); IP (IPAddress).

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
1. Inspect the triggering MicrosoftGraphActivityLogs record(s) and pivot on UserId, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting MicrosoftGraphActivityLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
