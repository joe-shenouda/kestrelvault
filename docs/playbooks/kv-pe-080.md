# [KV-PE-080] Custom Systemd Service Unit Dropped Outside Package Manager

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1543.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time detection of new systemd service unit files written outside standard package managers.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where ActionType in~ ("FileCreated", "FileModified")
| where FolderPath startswith "/etc/systemd/system" and FileName endswith ".service"
| where InitiatingProcessFileName !in~ ("dpkg", "apt", "rpm", "yum", "dnf", "systemd")
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, FolderPath, FileName, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude configuration management agents such as ansible or puppet.

## Analyst Triage Steps
1. Inspect the ExecStart directive inside the newly created .service unit file.

## Containment Steps
1. Disable and remove the unauthorized systemd service and isolate the host.
