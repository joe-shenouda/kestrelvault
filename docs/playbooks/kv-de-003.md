# [KV-DE-003] Windows Security or PowerShell Event Log Cleared

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1070.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Windows Security or PowerShell Event Log Cleared. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("wevtutil.exe", "powershell.exe", "pwsh.exe", "wmic.exe")
| where ProcessCommandLine has_any ("wevtutil cl", "clear-log", "Clear-EventLog", "delete-log", "log clear", " wevtutil cl ")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching windows security or powershell event log cleared and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the windows security or powershell event log cleared alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the windows security or powershell event log cleared event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to windows security or powershell event log cleared, then rotate credentials used on the host.
