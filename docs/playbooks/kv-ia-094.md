# [KV-IA-094] Unapproved Splashtop Streamer Execution on Endpoint

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1219
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unapproved Splashtop Streamer Execution on Endpoint. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("Splashtop.exe", "SplashtopStreamer.exe", "SRManager.exe", "SRAgent.exe", "SplashtopBusiness.exe")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unapproved splashtop streamer execution on endpoint and record every approved exception in change control.

## Analyst Triage Steps
1. Review the unapproved splashtop streamer execution on endpoint alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate unapproved splashtop streamer execution on endpoint and determine scope.

## Containment Steps
1. Contain the affected entity associated with unapproved splashtop streamer execution on endpoint using the least disruptive control and preserve evidence.
2. Remediate the root cause for unapproved splashtop streamer execution on endpoint, rotate exposed credentials, and document the validation outcome.
