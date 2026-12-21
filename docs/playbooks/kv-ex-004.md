# [KV-EX-004] Rapid Mass File Modification Indicative of Ransomware

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Status:** `production` (`v1.0.0`)

## Description
Rapid Mass File Modification Indicative of Ransomware. Analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where Timestamp > ago(1h)
| where ActionType in~ ("FileModified", "FileRenamed", "FileCreated")
| where FileName matches regex @"(?i)\.(docx?|xlsx?|pptx?|pdf|jpe?g|png|zip|txt|csv|sql|bak)$"
| summarize ModifiedFiles = count(), DistinctNames = dcount(FileName), Folders = dcount(FolderPath) by DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName
| where ModifiedFiles >= 100 and Folders >= 5
| project Timestamp = now(), DeviceName, AccountName, InitiatingProcessFileName, ModifiedFiles, DistinctNames, Folders
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved bulk migration and backup software must be allow-listed by signed binary and change window.

## Analyst Triage Steps
1. Assess the scope of the rapid mass file modification indicative of ransomware event by identifying affected data, destinations, accounts, and recovery points.
2. Correlate the mapped entities with storage, mail, endpoint, and network telemetry to confirm whether data left the organization or recovery was impaired.

## Containment Steps
1. Contain the source and destination of rapid mass file modification indicative of ransomware, disable compromised accounts, and block external transfer endpoints.
2. Preserve evidence, validate backup and recovery integrity, and escalate to the incident response and data-protection process.
