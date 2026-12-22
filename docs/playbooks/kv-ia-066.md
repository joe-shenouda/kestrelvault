# [KV-IA-066] Shortcut File Executing Remote Script or Network Binary

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1204.002, T1059, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Shortcut File Executing Remote Script or Network Binary. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`, URL:Url -> `FileOriginUrl`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FileName endswith ".lnk"
| where FolderPath has_any ("\\Downloads\\", "\\Temp\\", "\\Users\\Public\\", "\\Desktop\\")
| where FileOriginUrl has_any ("http://", "https://", "\\\\") or FileOriginReferrerUrl has_any ("http://", "https://") or FileOriginUrl has_any ("http://", "https://")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, FileOriginUrl, FileOriginReferrerUrl, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching shortcut file executing remote script or network binary and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the shortcut file executing remote script or network binary alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the shortcut file executing remote script or network binary event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to shortcut file executing remote script or network binary, then rotate credentials used on the host.
