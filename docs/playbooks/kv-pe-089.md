# [KV-PE-089] Windows Subsystem for Linux Used to Maintain Background Task

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1547
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Windows Subsystem for Linux Used to Maintain Background Task. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("wsl.exe", "bash.exe", "wslhost.exe", "wslservice.exe")
| where ProcessCommandLine has_any ("nohup", "cron", "systemd", "/etc/init.d", "/etc/rc.local", ".bashrc", "-u root", "--exec", "/etc/cron")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching windows subsystem for linux used to maintain background task and record every approved exception in change control.

## Analyst Triage Steps
1. Review the windows subsystem for linux used to maintain background task alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate windows subsystem for linux used to maintain background task and determine scope.

## Containment Steps
1. Contain the affected entity associated with windows subsystem for linux used to maintain background task using the least disruptive control and preserve evidence.
2. Remediate the root cause for windows subsystem for linux used to maintain background task, rotate exposed credentials, and document the validation outcome.
