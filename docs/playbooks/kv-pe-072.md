# [KV-PE-072] File Written to Office Startup Template Directory

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1137.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
File Written to Office Startup Template Directory. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath has_any ("\\Microsoft\\Word\\STARTUP\\", "\\Microsoft\\Excel\\XLSTART\\", "\\Microsoft\\PowerPoint\\STARTUP\\")
| where FileName matches regex @"(?i)\.(docm|dotm|xlsm|xlam|ppam|potm|vba|exe|dll|ps1|vbs|js|hta)$"
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching file written to office startup template directory and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the file written to office startup template directory directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
