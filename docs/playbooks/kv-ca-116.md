# [KV-CA-116] Automated Graph API Scraping of Teams Messages for Secrets

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1213, T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Automated Graph API Scraping of Teams Messages for Secrets. The rule analyzes MicrosoftGraphActivityLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Graph Activity Logs
- **Tables:** `MicrosoftGraphActivityLogs`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1h)
| where RequestMethod =~ "GET"
| where RequestUri has_any ("/chats/", "/messages", "/channels/", "/teams/")
| summarize Requests = count(), URIs = dcount(RequestUri), Apps = dcount(AppId) by UserId, IPAddress
| where Requests >= 100
| project TimeGenerated = now(), UserId, IPAddress, Requests, URIs, Apps
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approve Teams backup, compliance, and archiving applications by AppId in kv_approved_automation.

## Analyst Triage Steps
1. Compare the automated graph api scraping of teams messages for secrets change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
