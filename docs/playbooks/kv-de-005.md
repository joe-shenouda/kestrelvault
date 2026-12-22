# [KV-DE-005] PowerShell AMSI Bypass Pattern Observed in Command Line

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1218.007, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
PowerShell AMSI Bypass Pattern Observed in Command Line. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("amsiInitFailed", "AmsiScanBuffer", "AmsiUtils", "amsi.dll", "amsiContext", "AmsiProvider", "amsiSession")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow only approved security-testing scripts on dedicated lab hosts with signed parent processes.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the powershell amsi bypass pattern observed in command line alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the powershell amsi bypass pattern observed in command line event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to powershell amsi bypass pattern observed in command line, then rotate credentials used on the host.
