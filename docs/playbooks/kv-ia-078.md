# [KV-IA-078] Compiled HTML Help Process Spawning External Binary

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1218.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Compiled HTML Help Process Spawning External Binary. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where InitiatingProcessFileName =~ "hh.exe"
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "certutil.exe", "curl.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching compiled html help process spawning external binary and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the compiled html help process spawning external binary alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the compiled html help process spawning external binary event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to compiled html help process spawning external binary, then rotate credentials used on the host.
