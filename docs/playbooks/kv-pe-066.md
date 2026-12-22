# [KV-PE-066] Signed Binary Loading Unsigned Library From Non-System Folder

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1574.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Persistence detection for Signed Binary Loading Unsigned Library From Non-System Folder using DeviceImageLoadEvents (MITRE ATT&CK T1574.002), correlating Host (DeviceName); Account (AccountName).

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
1. Inspect the triggering DeviceImageLoadEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting DeviceImageLoadEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
