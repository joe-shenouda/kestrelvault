# [KV-PE-083] Unsigned macOS LaunchAgent or LaunchDaemon Property List Added

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1543.001, T1543.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unsigned macOS LaunchAgent or LaunchDaemon Property List Added. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where FileName endswith ".plist"
| where FolderPath has_any ("/Library/LaunchAgents/", "/Library/LaunchDaemons/", "/Users/Shared/")
| where InitiatingProcessFileName !in~ ("installer", "installd", "softwareupdated", "pkgbuild")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unsigned macos launchagent or launchdaemon property list added and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unsigned macos launchagent or launchdaemon property list added alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unsigned macos launchagent or launchdaemon property list added event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unsigned macos launchagent or launchdaemon property list added, then rotate credentials used on the host.
