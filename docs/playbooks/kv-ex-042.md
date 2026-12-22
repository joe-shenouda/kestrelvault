# [KV-EX-042] Cleartext FTP Client Uploading Files to External Host

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1048.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Cleartext FTP Client Uploading Files to External Host. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("ftp.exe", "ftp", "lftp.exe", "lftp")
| where ProcessCommandLine has_any ("put ", "mput ", "ftp://", "open ", "-e ", "-u ")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Legacy FTP is prohibited for sensitive data; approved lab transfers require a documented host and destination.

## Analyst Triage Steps
1. Assess the scope of the cleartext ftp client uploading files to external host event by identifying affected data, destinations, accounts, and recovery points.
2. Correlate the mapped entities with storage, mail, endpoint, and network telemetry to confirm whether data left the organization or recovery was impaired.

## Containment Steps
1. Contain the source and destination of cleartext ftp client uploading files to external host, disable compromised accounts, and block external transfer endpoints.
2. Preserve evidence, validate backup and recovery integrity, and escalate to the incident response and data-protection process.
