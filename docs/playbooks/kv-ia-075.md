# [KV-IA-075] Script or Unsigned Binary Launched From Removable Media

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1091
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Script or Unsigned Binary Launched From Removable Media. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FolderPath matches regex @"^[E-Ze-z]:\\"
| where FileName matches regex @"(?i)\.(exe|dll|ps1|vbs|js|bat|cmd|hta|scr|msi|lnk)$"
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching script or unsigned binary launched from removable media and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the script or unsigned binary launched from removable media alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the script or unsigned binary launched from removable media event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to script or unsigned binary launched from removable media, then rotate credentials used on the host.
