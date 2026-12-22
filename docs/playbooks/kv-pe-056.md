# [KV-PE-056] Scheduled Task Created Executing Payload in User Directory

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1053.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time detection of scheduled task creation referencing scripts or user-writable folders.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
| where ProcessCommandLine has_any ("\\Users\\", "\\ProgramData\\", "\\Temp\\", "powershell", "wscript", "mshta", "cmd.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified software updater tasks by signed initiating process.

## Analyst Triage Steps
1. Inspect the task action target and review parent process lineage.

## Containment Steps
1. Delete the malicious scheduled task and isolate the endpoint.
