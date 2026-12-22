# [KV-PE-085] Remote Desktop Service Enabled Locally on Workstation

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1021.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Remote Desktop Service Enabled Locally on Workstation. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\Terminal Server"
| where RegistryValueName =~ "fDenyTSConnections"
| where RegistryValueData == "0"
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching remote desktop service enabled locally on workstation and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the remote desktop service enabled locally on workstation alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the remote desktop service enabled locally on workstation event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to remote desktop service enabled locally on workstation, then rotate credentials used on the host.
