# [KV-DE-015] Unsigned Kernel Driver Loaded on Protected Endpoint

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1014
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Unsigned Kernel Driver Loaded on Protected Endpoint. Analyzes DeviceImageLoadEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceImageLoadEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceImageLoadEvents
| where FileName endswith ".sys"
| where FolderPath has_any ("\\Temp\\", "\\Users\\Public\\", "\\AppData\\", "\\Downloads\\", "\\ProgramData\\")
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved third-party drivers must be signed by Microsoft attestation and installed from a managed driver store.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unsigned kernel driver loaded on protected endpoint alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unsigned kernel driver loaded on protected endpoint event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unsigned kernel driver loaded on protected endpoint, then rotate credentials used on the host.
