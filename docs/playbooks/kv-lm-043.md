# [KV-LM-043] Robocopy Staging Binaries to Remote C$ or ADMIN$ Share

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Robocopy Staging Binaries to Remote C$ or ADMIN$ Share. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "robocopy.exe"
| where ProcessCommandLine has_any ("C$", "ADMIN$", "IPC$")
| where ProcessCommandLine has_any (".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".scr", ".iso")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching robocopy staging binaries to remote c$ or admin$ share and record every approved exception in change control.

## Analyst Triage Steps
1. Review the robocopy staging binaries to remote c$ or admin$ share alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate robocopy staging binaries to remote c$ or admin$ share and determine scope.

## Containment Steps
1. Contain the affected entity associated with robocopy staging binaries to remote c$ or admin$ share using the least disruptive control and preserve evidence.
2. Remediate the root cause for robocopy staging binaries to remote c$ or admin$ share, rotate exposed credentials, and document the validation outcome.
