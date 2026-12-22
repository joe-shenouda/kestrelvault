# [KV-EX-006] Archiver Compressing Sensitive Directories in Temp

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1560.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Archiver Compressing Sensitive Directories in Temp. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("7z.exe", "7zG.exe", "WinRAR.exe", "rar.exe", "tar.exe", "zip.exe")
| where ProcessCommandLine has_any ("\\Temp\\", "/tmp/", "\\Users\\Public\\", "\\ProgramData\\")
| where ProcessCommandLine has_any ("\\Users\\", "\\Documents\\", "\\Desktop\\", "\\Finance\\", "\\HR\\", "\\Legal\\", "-mx", "-mhe")
| where ProcessCommandLine has_any (" a ", "a -", "-a ", "compress", "-cf")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup archivers should write to a documented backup share and run under a dedicated service account.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the archiver compressing sensitive directories in temp alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the archiver compressing sensitive directories in temp event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to archiver compressing sensitive directories in temp, then rotate credentials used on the host.
