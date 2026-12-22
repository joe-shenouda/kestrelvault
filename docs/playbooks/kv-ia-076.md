# [KV-IA-076] Windows Search Protocol Invoked Pointing to Remote Share

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1105
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Windows Search Protocol Invoked Pointing to Remote Share. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where ProcessCommandLine has_any ("search-ms:", "search:query=")
| where ProcessCommandLine has_any ("\\\\", "http://", "https://")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, FolderPath
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching windows search protocol invoked pointing to remote share and record every approved exception in change control.

## Analyst Triage Steps
1. Review the windows search protocol invoked pointing to remote share alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate windows search protocol invoked pointing to remote share and determine scope.

## Containment Steps
1. Contain the affected entity associated with windows search protocol invoked pointing to remote share using the least disruptive control and preserve evidence.
2. Remediate the root cause for windows search protocol invoked pointing to remote share, rotate exposed credentials, and document the validation outcome.
