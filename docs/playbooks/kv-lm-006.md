# [KV-LM-006] Remote Windows Service Created via SC Utility

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1543.003, T1569.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Remote Windows Service Created via SC Utility. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "sc.exe"
| where ProcessCommandLine has "create" and ProcessCommandLine has_any ("\\\\", "binPath", "start=")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching remote windows service created via sc utility and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the remote windows service created via sc utility alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the remote windows service created via sc utility event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to remote windows service created via sc utility, then rotate credentials used on the host.
