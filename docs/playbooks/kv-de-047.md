# [KV-DE-047] Program Compatibility Assistant Spawning Script Host

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1202
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Program Compatibility Assistant Spawning Script Host. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "pcalua.exe"
| where ProcessCommandLine has_any ("-a", "cmd.exe", "powershell", "pwsh", "wscript", "mshta", "regsvr32", "rundll32")
| where ProcessCommandLine has_any ("\\Temp\\", "\\Users\\", "\\Downloads\\", "\\Public\\", "http://", "https://")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching program compatibility assistant spawning script host and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the program compatibility assistant spawning script host alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the program compatibility assistant spawning script host event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to program compatibility assistant spawning script host, then rotate credentials used on the host.
