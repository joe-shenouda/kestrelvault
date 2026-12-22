# [KV-PE-059] Script or Shortcut Written to User or Common Startup Folder

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1547.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Persistence detection for Script or Shortcut Written to User or Common Startup Folder using DeviceFileEvents (MITRE ATT&CK T1547.001), correlating Host (DeviceName); Account (InitiatingProcessAccountName).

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
1. Inspect the triggering DeviceFileEvents record(s) and pivot on DeviceName, InitiatingProcessAccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting DeviceFileEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
