# [KV-EX-018] Endpoint Uploading Data to Anonymous File-Sharing Host

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Endpoint Uploading Data to Anonymous File-Sharing Host. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("megacopy.exe", "megasync.exe", "mega-get.exe", "curl.exe", "curl", "wget.exe", "wget", "rclone.exe")
| where ProcessCommandLine has_any ("mega.nz", "mega.co.nz", "file.io", "transfer.sh", "anonfiles", "gofile.io", "0x0.st", "bashupload.com", "tmpfiles.org", "ufile.io")
| where ProcessCommandLine has_any ("upload", "-F", "-T", "copy", "send", "POST", "PUT")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching endpoint uploading data to anonymous file-sharing host and record every approved exception in change control.

## Analyst Triage Steps
1. Assess the scope of the endpoint uploading data to anonymous file-sharing host event by identifying affected data, destinations, accounts, and recovery points.
2. Correlate the mapped entities with storage, mail, endpoint, and network telemetry to confirm whether data left the organization or recovery was impaired.

## Containment Steps
1. Contain the source and destination of endpoint uploading data to anonymous file-sharing host, disable compromised accounts, and block external transfer endpoints.
2. Preserve evidence, validate backup and recovery integrity, and escalate to the incident response and data-protection process.
