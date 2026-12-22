# [KV-LM-014] WinRS Utility Invoked to Execute Remote Command

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
WinRS Utility Invoked to Execute Remote Command. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "winrs.exe"
| where ProcessCommandLine has_any ("-r:", "-remote:", "cmd", "powershell")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching winrs utility invoked to execute remote command and record every approved exception in change control.

## Analyst Triage Steps
1. Review the winrs utility invoked to execute remote command alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate winrs utility invoked to execute remote command and determine scope.

## Containment Steps
1. Contain the affected entity associated with winrs utility invoked to execute remote command using the least disruptive control and preserve evidence.
2. Remediate the root cause for winrs utility invoked to execute remote command, rotate exposed credentials, and document the validation outcome.
