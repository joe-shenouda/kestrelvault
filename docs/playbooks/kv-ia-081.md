# [KV-IA-081] Execution of Unapproved Remote Monitoring and Management Tool

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1219
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Near-real-time detection of common third-party RMM binaries executed outside authorized management scope.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("AnyDesk.exe", "ScreenConnect.ClientService.exe", "RustDesk.exe", "AteraAgent.exe", "MeshAgent.exe", "Splashtop.exe")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Remove your organization's sanctioned RMM binary from the FileName list.

## Analyst Triage Steps
1. Confirm with the user whether IT support requested remote access.

## Containment Steps
1. Isolate endpoint and block the RMM binary hash via Defender indicators.
