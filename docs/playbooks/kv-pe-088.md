# [KV-PE-088] Windows Time Service Provider Library Path Altered

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1547.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Windows Time Service Provider Library Path Altered. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\W32Time\\TimeProviders\\"
| where RegistryValueName =~ "DllName"
| where not(RegistryValueData endswith "w32time.dll")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching windows time service provider library path altered and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the windows time service provider library path altered alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the windows time service provider library path altered event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to windows time service provider library path altered, then rotate credentials used on the host.
