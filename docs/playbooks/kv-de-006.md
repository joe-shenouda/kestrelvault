# [KV-DE-006] Potential ETW Telemetry Tampering by Non-System Binary

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Potential ETW Telemetry Tampering by Non-System Binary. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "python.exe", "python3")
| where ProcessCommandLine has_any ("EtwEventWrite", "EtwpCreateEtwThread", "EventWrite", "ntdll.dll", "ETW")
| where ProcessCommandLine has_any ("VirtualProtect", "WriteProcessMemory", "Marshal", "patch", "ret", "NtProtectVirtualMemory")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** EDR and approved profiling agents must be allow-listed by signed binary and parent process.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the potential etw telemetry tampering by non-system binary alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the potential etw telemetry tampering by non-system binary event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to potential etw telemetry tampering by non-system binary, then rotate credentials used on the host.
