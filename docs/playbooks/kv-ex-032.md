# [KV-EX-032] Multiple Ransom Note Filenames Written Across Folders

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1486
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Multiple Ransom Note Filenames Written Across Folders. Analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where ActionType in~ ("FileCreated", "FileRenamed")
| where FileName matches regex @"(?i)(readme|read_me|decrypt|restore|recover|how_to|ransom|unlock).*\.(txt|html|hta|rtf)$"
| summarize Files = count(), Folders = dcount(FolderPath), SampleName = any(FileName) by DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName
| where Files >= 3 and Folders >= 2
| project Timestamp = now(), DeviceName, AccountName, InitiatingProcessFileName, Files, Folders, SampleName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Ransomware canaries and tabletop exercises must use a documented test host and marker filename.

## Analyst Triage Steps
1. Assess the scope of the multiple ransom note filenames written across folders event by identifying affected data, destinations, accounts, and recovery points.
2. Correlate the mapped entities with storage, mail, endpoint, and network telemetry to confirm whether data left the organization or recovery was impaired.

## Containment Steps
1. Contain the source and destination of multiple ransom note filenames written across folders, disable compromised accounts, and block external transfer endpoints.
2. Preserve evidence, validate backup and recovery integrity, and escalate to the incident response and data-protection process.
