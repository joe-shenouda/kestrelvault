# [KV-DE-006] Potential ETW Telemetry Tampering by Non-System Binary

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT DefenseEvasion detection for Potential ETW Telemetry Tampering by Non-System Binary using DeviceProcessEvents (MITRE ATT&CK T1562.001), correlating Host (DeviceName); Account (AccountName).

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
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
