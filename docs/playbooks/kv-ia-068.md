# [KV-IA-068] Windows Installer Executing Remote Package Silently

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1218.007
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Windows Installer Executing Remote Package Silently. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "msiexec.exe"
| where ProcessCommandLine has_any ("http://", "https://")
| where ProcessCommandLine has_any ("/q", "/qn", "/quiet", "/i")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching windows installer executing remote package silently and record every approved exception in change control.

## Analyst Triage Steps
1. Review the windows installer executing remote package silently alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate windows installer executing remote package silently and determine scope.

## Containment Steps
1. Contain the affected entity associated with windows installer executing remote package silently using the least disruptive control and preserve evidence.
2. Remediate the root cause for windows installer executing remote package silently, rotate exposed credentials, and document the validation outcome.
