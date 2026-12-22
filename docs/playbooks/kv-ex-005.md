# [KV-EX-005] Rclone Invoked to Sync Local Data to External Cloud

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Rclone Invoked to Sync Local Data to External Cloud. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("rclone.exe", "rclone")
| where ProcessCommandLine has_any ("copy", "sync", "move", "--config", "remote:")
| where ProcessCommandLine has_any ("remote:", "http://", "https://", "ftp", "s3", "drive", "mega", "onedrive", "dropbox")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup and migration scripts using rclone require a named device, account and destination allow-list.

## Analyst Triage Steps
1. Assess the scope of the rclone invoked to sync local data to external cloud event by identifying affected data, destinations, accounts, and recovery points.
2. Correlate the mapped entities with storage, mail, endpoint, and network telemetry to confirm whether data left the organization or recovery was impaired.

## Containment Steps
1. Contain the source and destination of rclone invoked to sync local data to external cloud, disable compromised accounts, and block external transfer endpoints.
2. Preserve evidence, validate backup and recovery integrity, and escalate to the incident response and data-protection process.
