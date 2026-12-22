# [KV-EX-022] Enterprise App Reading High Volume of Mailboxes via Graph

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1098.001, T1114.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Exfiltration detection for Enterprise App Reading High Volume of Mailboxes via Graph using MicrosoftGraphActivityLogs (MITRE ATT&CK T1098.001, T1114.002), correlating CloudApplication (AppId); IP (IPAddress).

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
| summarize TimeGenerated = max(TimeGenerated), Requests = count(), Mailboxes = dcount(UserId), URIs = dcount(RequestUri) by AppId, IPAddress
| where Requests >= 500
| project TimeGenerated, AppId, IPAddress, Requests, Mailboxes, URIs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup and compliance applications need application-owner approval and least-privilege Mail.Read scope.

## Analyst Triage Steps
1. Inspect the triggering MicrosoftGraphActivityLogs record(s) and pivot on AppId, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting MicrosoftGraphActivityLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
