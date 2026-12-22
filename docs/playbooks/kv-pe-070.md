# [KV-PE-070] Existing Windows Service Binary Path Reconfigured to Script

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1543.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Existing Windows Service Binary Path Reconfigured to Script. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\CurrentControlSet\\Services\\"
| where RegistryValueName =~ "ImagePath"
| where RegistryValueData has_any ("cmd.exe", "powershell", "wscript", "mshta", "\\Users\\", "\\Temp\\", "\\ProgramData\\", "\\Public\\", "\\AppData\\")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching existing windows service binary path reconfigured to script and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the existing windows service binary path reconfigured to script alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the existing windows service binary path reconfigured to script event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to existing windows service binary path reconfigured to script, then rotate credentials used on the host.
