# [KV-DE-048] Linux Audit Daemon Stopped or Rules Flushed

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Linux Audit Daemon Stopped or Rules Flushed. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("systemctl", "service", "auditctl", "killall", "pkill", "sh", "bash")
| where ProcessCommandLine has_any ("stop auditd", "disable auditd", "auditctl -e 0", "auditctl --delete", "auditctl -D", "killall auditd", "pkill auditd", "service auditd stop")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching linux audit daemon stopped or rules flushed and record every approved exception in change control.

## Analyst Triage Steps
1. Review the linux audit daemon stopped or rules flushed alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate linux audit daemon stopped or rules flushed and determine scope.

## Containment Steps
1. Contain the affected entity associated with linux audit daemon stopped or rules flushed using the least disruptive control and preserve evidence.
2. Remediate the root cause for linux audit daemon stopped or rules flushed, rotate exposed credentials, and document the validation outcome.
