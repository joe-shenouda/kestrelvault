# [KV-PE-071] Browser Launched Loading Unpacked Local Extension Directory

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1176
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Browser Launched Loading Unpacked Local Extension Directory. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "vivaldi.exe")
| where ProcessCommandLine has_any ("--load-extension", "--disable-extensions-except")
| where ProcessCommandLine has_any ("\\Users\\", "\\Temp\\", "\\Downloads\\", "\\AppData\\")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, FolderPath
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Developer workstations with approved unpacked extensions need a named user and extension path exception.

## Analyst Triage Steps
1. Validate the browser launched loading unpacked local extension directory directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
