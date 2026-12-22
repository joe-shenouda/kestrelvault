# [KV-DE-014] Suspicious Process Spawned in Suspended State From Temp

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1055.012
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Suspicious Process Spawned in Suspended State From Temp. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FolderPath has_any ("\\Temp\\", "\\AppData\\Local\\Temp\\", "\\Users\\Public\\", "\\Downloads\\")
| where FileName endswith ".exe" or FileName endswith ".dll" or FileName endswith ".scr"
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching suspicious process spawned in suspended state from temp and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the suspicious process spawned in suspended state from temp alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the suspicious process spawned in suspended state from temp event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to suspicious process spawned in suspended state from temp, then rotate credentials used on the host.
