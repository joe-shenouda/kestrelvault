# [KV-LM-009] Terminal Services Session Hijack via Tscon Utility

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1563.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Terminal Services Session Hijack via Tscon Utility. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "tscon.exe"
| where ProcessCommandLine has_any ("/dest:console", "/dest:rdp-tcp", "session", "rdp-tcp#")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching terminal services session hijack via tscon utility and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the terminal services session hijack via tscon utility alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the terminal services session hijack via tscon utility event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to terminal services session hijack via tscon utility, then rotate credentials used on the host.
