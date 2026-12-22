# [KV-PE-073] Active Setup Stub Path Registered Pointing to User Binary

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1547.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Active Setup Stub Path Registered Pointing to User Binary. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\Active Setup\\Installed Components\\"
| where RegistryValueName =~ "StubPath"
| where RegistryValueData has_any ("\\Users\\", "\\AppData\\", "\\Temp\\", "\\Public\\", "powershell", "cmd.exe", "wscript", "mshta")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching active setup stub path registered pointing to user binary and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the active setup stub path registered pointing to user binary alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the active setup stub path registered pointing to user binary event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to active setup stub path registered pointing to user binary, then rotate credentials used on the host.
