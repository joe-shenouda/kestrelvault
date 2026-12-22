# [KV-CA-116] Automated Graph API Scraping of Teams Messages for Secrets

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1213, T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Automated Graph API Scraping of Teams Messages for Secrets using MicrosoftGraphActivityLogs (MITRE ATT&CK T1213, T1566.002), correlating Account (UserId); IP (IPAddress).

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
| summarize TimeGenerated = max(TimeGenerated), Requests = count(), URIs = dcount(RequestUri), Apps = dcount(AppId) by UserId, IPAddress
| where Requests >= 100
| project TimeGenerated, UserId, IPAddress, Requests, URIs, Apps
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approve Teams backup, compliance, and archiving applications by AppId in kv_approved_automation.

## Analyst Triage Steps
1. Inspect the triggering MicrosoftGraphActivityLogs record(s) and pivot on UserId, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting MicrosoftGraphActivityLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
