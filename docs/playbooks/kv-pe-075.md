# [KV-PE-075] Global Application Initialization Library Modified

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1546.010
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Global Application Initialization Library Modified. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\Windows\\CurrentVersion\\Windows"
| where RegistryValueName =~ "AppInit_DLLs"
| where isnotempty(RegistryValueData)
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** AppInit_DLLs should remain empty; approved legacy applications require security approval and a signed DLL path.

## Analyst Triage Steps
1. Review the global application initialization library modified alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate global application initialization library modified and determine scope.

## Containment Steps
1. Contain the affected entity associated with global application initialization library modified using the least disruptive control and preserve evidence.
2. Remediate the root cause for global application initialization library modified, rotate exposed credentials, and document the validation outcome.
