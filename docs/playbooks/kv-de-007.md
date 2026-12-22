# [KV-DE-007] Rundll32 Executing Payload From User-Writable Path

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1574.002, T1218.011
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Rundll32 Executing Payload From User-Writable Path. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "rundll32.exe"
| where ProcessCommandLine has_any ("\\Users\\", "\\AppData\\", "\\Temp\\", "\\Downloads\\", "\\ProgramData\\", "\\Public\\")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching rundll32 executing payload from user-writable path and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the rundll32 executing payload from user-writable path alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the rundll32 executing payload from user-writable path event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to rundll32 executing payload from user-writable path, then rotate credentials used on the host.
