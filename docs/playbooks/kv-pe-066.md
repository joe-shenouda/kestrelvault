# [KV-PE-066] Signed Binary Loading Unsigned Library From Non-System Folder

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1574.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Signed Binary Loading Unsigned Library From Non-System Folder. The rule analyzes DeviceImageLoadEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceImageLoadEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceImageLoadEvents
| where FileName endswith ".dll"
| where FolderPath has_any ("\\Users\\", "\\ProgramData\\", "\\Temp\\", "\\Public\\")
| where InitiatingProcessFileName in~ ("Teams.exe", "OneDrive.exe", "OUTLOOK.EXE", "WINWORD.EXE", "EXCEL.EXE", "Code.exe", "Git.exe", "chrome.exe", "msedge.exe")
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessFolderPath, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved user-mode plugins and signed application updates should be allow-listed by DLL hash and folder.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the signed binary loading unsigned library from non-system folder alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the signed binary loading unsigned library from non-system folder event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to signed binary loading unsigned library from non-system folder, then rotate credentials used on the host.
