# [KV-EX-022] Enterprise App Reading High Volume of Mailboxes via Graph

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1098.001, T1114.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Enterprise App Reading High Volume of Mailboxes via Graph. Analyzes MicrosoftGraphActivityLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Graph Activity Logs
- **Tables:** `MicrosoftGraphActivityLogs`
- **Entity mappings:** CloudApplication:AppId -> `AppId`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1h)
| where RequestMethod =~ "GET"
| where RequestUri has_any ("/users/", "/messages", "/mailFolders", "/mail")
| where Scopes has_any ("Mail.Read", "Mail.ReadWrite")
| summarize Requests = count(), Mailboxes = dcount(UserId), URIs = dcount(RequestUri) by AppId, IPAddress
| where Requests >= 500
| project TimeGenerated = now(), AppId, IPAddress, Requests, Mailboxes, URIs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup and compliance applications need application-owner approval and least-privilege Mail.Read scope.

## Analyst Triage Steps
1. Compare the enterprise app reading high volume of mailboxes via graph change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
