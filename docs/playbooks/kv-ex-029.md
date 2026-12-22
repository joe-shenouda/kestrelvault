# [KV-EX-029] Cipher Utility Invoked to Overwrite Deleted Disk Data

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Cipher Utility Invoked to Overwrite Deleted Disk Data. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "cipher.exe"
| where ProcessCommandLine has_any ("/w", "/W")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Authorized disk sanitization must run from signed imaging media under a documented media-destruction procedure.

## Analyst Triage Steps
1. Review the cipher utility invoked to overwrite deleted disk data alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate cipher utility invoked to overwrite deleted disk data and determine scope.

## Containment Steps
1. Contain the affected entity associated with cipher utility invoked to overwrite deleted disk data using the least disruptive control and preserve evidence.
2. Remediate the root cause for cipher utility invoked to overwrite deleted disk data, rotate exposed credentials, and document the validation outcome.
