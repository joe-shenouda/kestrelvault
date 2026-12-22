# [KV-IA-069] OneNote Spawning Embedded Script or Binary Payload

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1204.002, T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
OneNote Spawning Embedded Script or Binary Payload. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("ONENOTE.EXE", "ONENOTEM.EXE")
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching onenote spawning embedded script or binary payload and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the onenote spawning embedded script or binary payload alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the onenote spawning embedded script or binary payload event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to onenote spawning embedded script or binary payload, then rotate credentials used on the host.
