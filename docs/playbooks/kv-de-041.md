# [KV-DE-041] BITSAdmin Invoked to Download Hidden Payload

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1197
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
BITSAdmin Invoked to Download Hidden Payload. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "bitsadmin.exe"
| where ProcessCommandLine has_any ("/transfer", "/addfile", "/upload")
| where ProcessCommandLine has_any ("/hidden", "http://", "https://", "\\\\", "/download")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching bitsadmin invoked to download hidden payload and record every approved exception in change control.

## Analyst Triage Steps
1. Review the bitsadmin invoked to download hidden payload alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate bitsadmin invoked to download hidden payload and determine scope.

## Containment Steps
1. Contain the affected entity associated with bitsadmin invoked to download hidden payload using the least disruptive control and preserve evidence.
2. Remediate the root cause for bitsadmin invoked to download hidden payload, rotate exposed credentials, and document the validation outcome.
