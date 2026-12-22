# [KV-PE-058] Startup Run Entry Pointing to Script Host or Encoded Command

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1547.001, T1059.001, T1027
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Startup Run Entry Pointing to Script Host or Encoded Command. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has_any ("\\CurrentVersion\\Run", "\\CurrentVersion\\RunOnce")
| where RegistryValueData has_any ("wscript", "cscript", "mshta", "powershell", "-enc", "EncodedCommand", "cmd.exe /c", "\\Temp\\", "\\AppData\\")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching startup run entry pointing to script host or encoded command and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the startup run entry pointing to script host or encoded command alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the startup run entry pointing to script host or encoded command event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to startup run entry pointing to script host or encoded command, then rotate credentials used on the host.
