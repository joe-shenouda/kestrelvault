# [KV-PE-090] Common Desktop or Taskbar Shortcut Modified to Launch Script

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1547.009
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Common Desktop or Taskbar Shortcut Modified to Launch Script. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where FileName endswith ".lnk"
| where FolderPath has_any ("\\Desktop\\", "\\TaskBar\\", "\\Start Menu\\", "\\Quick Launch\\")
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching common desktop or taskbar shortcut modified to launch script and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the common desktop or taskbar shortcut modified to launch script alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the common desktop or taskbar shortcut modified to launch script event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to common desktop or taskbar shortcut modified to launch script, then rotate credentials used on the host.
