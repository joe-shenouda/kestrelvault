# [KV-EX-043] Bulk Retrieval of BitLocker Recovery Keys From Entra ID

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Retrieval of BitLocker Recovery Keys From Entra ID. Analyzes MicrosoftGraphActivityLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Reads = count(), Paths = dcount(RequestUri) by UserId, IPAddress, AppId
| where Reads >= 10
| project TimeGenerated = now(), UserId, IPAddress, AppId, Reads, Paths
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved BitLocker recovery key access must be limited to helpdesk roles and audited per device request.

## Analyst Triage Steps
1. Assess the scope of the bulk retrieval of bitlocker recovery keys from entra id event by identifying affected data, destinations, accounts, and recovery points.
2. Correlate the mapped entities with storage, mail, endpoint, and network telemetry to confirm whether data left the organization or recovery was impaired.

## Containment Steps
1. Contain the source and destination of bulk retrieval of bitlocker recovery keys from entra id, disable compromised accounts, and block external transfer endpoints.
2. Preserve evidence, validate backup and recovery integrity, and escalate to the incident response and data-protection process.
