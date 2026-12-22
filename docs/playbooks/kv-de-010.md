# [KV-DE-010] Suspicious File Timestamp Modification on Executable

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1070.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Suspicious File Timestamp Modification on Executable. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "touch.exe")
| where ProcessCommandLine has_any ("CreationTime", "LastWriteTime", "Set-ItemProperty", "SetFileTime", "timestomp", "touch -t", "touch -r")
| where ProcessCommandLine has_any (".exe", ".dll", ".ps1", ".bat", ".scr", ".sys")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching suspicious file timestamp modification on executable and record every approved exception in change control.

## Analyst Triage Steps
1. Review the suspicious file timestamp modification on executable alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate suspicious file timestamp modification on executable and determine scope.

## Containment Steps
1. Contain the affected entity associated with suspicious file timestamp modification on executable using the least disruptive control and preserve evidence.
2. Remediate the root cause for suspicious file timestamp modification on executable, rotate exposed credentials, and document the validation outcome.
