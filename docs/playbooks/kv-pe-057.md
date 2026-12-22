# [KV-PE-057] New System Service Configured With Binary in Temp or User Path

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1543.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
New System Service Configured With Binary in Temp or User Path. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("sc.exe", "powershell.exe", "pwsh.exe", "cmd.exe")
| where ProcessCommandLine has_any ("sc create", "sc.exe create", "New-Service")
| where ProcessCommandLine has_any ("\\Temp\\", "\\Users\\", "\\AppData\\", "\\ProgramData\\", "\\Public\\")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching new system service configured with binary in temp or user path and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the new system service configured with binary in temp or user path alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the new system service configured with binary in temp or user path event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to new system service configured with binary in temp or user path, then rotate credentials used on the host.
