# [KV-IA-063] Script Execution Originating From Mounted Disk Image

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1204.002, T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Script Execution Originating From Mounted Disk Image. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FolderPath matches regex @"^[D-Zd-z]:\\"
| where FileName matches regex @"(?i)\.(exe|dll|ps1|vbs|js|bat|cmd|hta|scr)$" or FileName in~ ("powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved removable-media business applications should be signed and allow-listed by publisher and drive label.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the script execution originating from mounted disk image alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the script execution originating from mounted disk image event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to script execution originating from mounted disk image, then rotate credentials used on the host.
