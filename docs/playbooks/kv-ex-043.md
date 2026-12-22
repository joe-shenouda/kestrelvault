# [KV-EX-043] Bulk Retrieval of BitLocker Recovery Keys From Entra ID

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for Bulk Retrieval of BitLocker Recovery Keys From Entra ID using MicrosoftGraphActivityLogs (MITRE ATT&CK T1552.001), correlating Account (UserId); IP (IPAddress).

## Required Telemetry
- **Connectors:** Microsoft Graph Activity Logs
- **Tables:** `MicrosoftGraphActivityLogs`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1h)
| where RequestMethod =~ "GET"
| where RequestUri has_any ("/recoveryKeys", "/bitlocker", "informationProtection/bitlocker", "deviceManagement/recoveryKeys")
| summarize TimeGenerated = max(TimeGenerated), Reads = count(), Paths = dcount(RequestUri) by UserId, IPAddress, AppId
| where Reads >= 10
| project TimeGenerated, UserId, IPAddress, AppId, Reads, Paths
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved BitLocker recovery key access must be limited to helpdesk roles and audited per device request.

## Analyst Triage Steps
1. Inspect the triggering MicrosoftGraphActivityLogs record(s) and pivot on UserId, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting MicrosoftGraphActivityLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
