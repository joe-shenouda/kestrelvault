# [KV-PE-082] Shared Library Preload Configuration Modified on Linux Host

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1574.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Shared Library Preload Configuration Modified on Linux Host. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where FileName =~ "ld.so.preload"
| where FolderPath has "/etc/"
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved preload libraries must be documented by package and business application owner before an exception is added.

## Analyst Triage Steps
1. Review the shared library preload configuration modified on linux host alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate shared library preload configuration modified on linux host and determine scope.

## Containment Steps
1. Contain the affected entity associated with shared library preload configuration modified on linux host using the least disruptive control and preserve evidence.
2. Remediate the root cause for shared library preload configuration modified on linux host, rotate exposed credentials, and document the validation outcome.
