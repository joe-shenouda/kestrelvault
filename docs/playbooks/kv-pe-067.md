# [KV-PE-067] Background Transfer Job Configured With Notification Command

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1197
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Background Transfer Job Configured With Notification Command. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("bitsadmin.exe", "powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("/SetNotifyCmdLine", "NotifyCmdLine", "NotificationCommand", "Set-BitsTransfer", "Start-BitsTransfer")
| where ProcessCommandLine has_any ("cmd.exe", "powershell", "wscript", "mshta", "http://", "https://", "\\Temp\\")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching background transfer job configured with notification command and record every approved exception in change control.

## Analyst Triage Steps
1. Review the background transfer job configured with notification command alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate background transfer job configured with notification command and determine scope.

## Containment Steps
1. Contain the affected entity associated with background transfer job configured with notification command using the least disruptive control and preserve evidence.
2. Remediate the root cause for background transfer job configured with notification command, rotate exposed credentials, and document the validation outcome.
