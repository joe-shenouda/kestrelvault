# [KV-DE-009] Certutil Invoked to Download or Decode Payload

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1140, T1105
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Certutil Invoked to Download or Decode Payload. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "certutil.exe"
| where ProcessCommandLine has_any ("-urlcache", "-split", "-decode", "-decodehex", "-verifyctl", "http://", "https://")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching certutil invoked to download or decode payload and record every approved exception in change control.

## Analyst Triage Steps
1. Review the certutil invoked to download or decode payload alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate certutil invoked to download or decode payload and determine scope.

## Containment Steps
1. Contain the affected entity associated with certutil invoked to download or decode payload using the least disruptive control and preserve evidence.
2. Remediate the root cause for certutil invoked to download or decode payload, rotate exposed credentials, and document the validation outcome.
