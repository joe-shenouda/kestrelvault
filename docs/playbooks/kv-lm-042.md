# [KV-LM-042] MMC Launching Remote Management Session From Temp

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
MMC Launching Remote Management Session From Temp. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "mmc.exe"
| where ProcessCommandLine has_any ("/computer=", "/node:", "/a", "-Embedding")
| where FolderPath has_any ("\\Temp\\", "\\Users\\Public\\", "\\AppData\\", "\\Downloads\\") or InitiatingProcessFileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "mshta.exe")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching mmc launching remote management session from temp and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the mmc launching remote management session from temp alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the mmc launching remote management session from temp event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to mmc launching remote management session from temp, then rotate credentials used on the host.
