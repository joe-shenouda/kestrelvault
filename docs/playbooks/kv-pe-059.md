# [KV-PE-059] Script or Shortcut Written to User or Common Startup Folder

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1547.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Script or Shortcut Written to User or Common Startup Folder. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath has "\\Startup\\"
| where FileName matches regex @"(?i)\.(exe|dll|ps1|vbs|js|bat|cmd|lnk|hta|url|scr)$"
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Signed enterprise startup shortcuts deployed by approved management tools need a hash-scoped exception.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the script or shortcut written to user or common startup folder alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the script or shortcut written to user or common startup folder event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to script or shortcut written to user or common startup folder, then rotate credentials used on the host.
