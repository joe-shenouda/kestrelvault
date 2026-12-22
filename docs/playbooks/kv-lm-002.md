# [KV-LM-002] WMI Invoked to Spawn Process on Remote Host

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1047
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time detection of WMIC or PowerShell WMI commands targeting remote hosts for process creation.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where (FileName =~ "wmic.exe" and ProcessCommandLine has "/node:" and ProcessCommandLine has "process call create")
   or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("Invoke-WmiMethod", "Invoke-CimMethod") and ProcessCommandLine has "ComputerName")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude approved IT administration jump hosts by DeviceName.

## Analyst Triage Steps
1. Identify the target remote hostname from ProcessCommandLine and inspect both endpoints.

## Containment Steps
1. Isolate source and target hosts and revoke compromised credentials.
