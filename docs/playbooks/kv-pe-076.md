# [KV-PE-076] Runtime Profiler Environment Variable Set for Persistence

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1574.012
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Runtime Profiler Environment Variable Set for Persistence. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryValueName has_any ("COR_ENABLE_PROFILING", "COR_PROFILER", "COR_PROFILER_PATH", "CORECLR_ENABLE_PROFILING", "CORECLR_PROFILER", "CORECLR_PROFILER_PATH")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved APM profilers must be allow-listed by CLSID, signed DLL path, and monitored application set.

## Analyst Triage Steps
1. Review the runtime profiler environment variable set for persistence alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate runtime profiler environment variable set for persistence and determine scope.

## Containment Steps
1. Contain the affected entity associated with runtime profiler environment variable set for persistence using the least disruptive control and preserve evidence.
2. Remediate the root cause for runtime profiler environment variable set for persistence, rotate exposed credentials, and document the validation outcome.
