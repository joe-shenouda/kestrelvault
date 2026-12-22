# [KV-CA-066] Unauthorized Read of Shell Command History Across Profiles

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized Read of Shell Command History Across Profiles. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FileName =~ "ConsoleHost_history.txt" or FolderPath has "PSReadLine"
| where InitiatingProcessFileName !in~ ("powershell.exe", "pwsh.exe", "code.exe", "WindowsTerminal.exe", "wt.exe", "MpCmdRun.exe")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unauthorized read of shell command history across profiles and record every approved exception in change control.

## Analyst Triage Steps
1. Review the unauthorized read of shell command history across profiles alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate unauthorized read of shell command history across profiles and determine scope.

## Containment Steps
1. Contain the affected entity associated with unauthorized read of shell command history across profiles using the least disruptive control and preserve evidence.
2. Remediate the root cause for unauthorized read of shell command history across profiles, rotate exposed credentials, and document the validation outcome.
