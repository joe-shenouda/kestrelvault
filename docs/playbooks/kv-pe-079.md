# [KV-PE-079] Linux Cron Job Created Executing Remote or Temp Script

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1053.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Linux Cron Job Created Executing Remote or Temp Script. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("crontab", "sh", "bash")
| where ProcessCommandLine has_any ("crontab", "/etc/cron", "cron.d", "/var/spool/cron")
| where ProcessCommandLine has_any ("curl", "wget", "http://", "https://", "/tmp/", "base64", "python", "bash -c")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching linux cron job created executing remote or temp script and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the linux cron job created executing remote or temp script alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the linux cron job created executing remote or temp script event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to linux cron job created executing remote or temp script, then rotate credentials used on the host.
