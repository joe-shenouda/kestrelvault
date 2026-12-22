# [KV-EX-002] Windows Boot Recovery Disabled via Bcdedit

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1490
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Windows Boot Recovery Disabled via Bcdedit. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "bcdedit.exe"
| where ProcessCommandLine has_any ("recoveryenabled no", "bootstatuspolicy ignoreallfailures", "recoveryenabled", "ignoreallfailures")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching windows boot recovery disabled via bcdedit and record every approved exception in change control.

## Analyst Triage Steps
1. Review the windows boot recovery disabled via bcdedit alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate windows boot recovery disabled via bcdedit and determine scope.

## Containment Steps
1. Contain the affected entity associated with windows boot recovery disabled via bcdedit using the least disruptive control and preserve evidence.
2. Remediate the root cause for windows boot recovery disabled via bcdedit, rotate exposed credentials, and document the validation outcome.
