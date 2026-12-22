# [KV-PE-062] PowerShell Profile Script Modified by Unexpected Process

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1546.013
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
PowerShell Profile Script Modified by Unexpected Process. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where FileName in~ ("profile.ps1", "Microsoft.PowerShell_profile.ps1", "Microsoft.VSCode_profile.ps1")
    or (FolderPath has "\\Documents\\PowerShell\\" and FileName endswith ".ps1")
| where InitiatingProcessFileName !in~ ("powershell.exe", "pwsh.exe", "code.exe", "WindowsTerminal.exe", "wt.exe")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching powershell profile script modified by unexpected process and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the powershell profile script modified by unexpected process alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the powershell profile script modified by unexpected process event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to powershell profile script modified by unexpected process, then rotate credentials used on the host.
