# [KV-CA-071] Process Memory Dump File Written to Public or Temp Directory

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1003.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Process Memory Dump File Written to Public or Temp Directory. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where ActionType =~ "FileCreated"
| where FileName endswith ".dmp" or FileName has_any ("lsass.dmp", "memory.dmp")
| where FolderPath has_any ("\\Temp\\", "\\Users\\Public\\", "\\ProgramData\\", "\\AppData\\Local\\Temp\\")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, FileSize, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching process memory dump file written to public or temp directory and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the process memory dump file written to public or temp directory directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
