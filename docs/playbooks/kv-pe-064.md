# [KV-PE-064] Image Execution Option Debugger Attached to System Binary

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1546.012
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Image Execution Option Debugger Attached to System Binary. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\Image File Execution Options\\"
| where RegistryKey has_any ("sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "cmd.exe", "explorer.exe", "lsass.exe", "winlogon.exe", "consent.exe", "taskmgr.exe")
| where RegistryValueName =~ "Debugger"
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching image execution option debugger attached to system binary and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the image execution option debugger attached to system binary alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the image execution option debugger attached to system binary event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to image execution option debugger attached to system binary, then rotate credentials used on the host.
