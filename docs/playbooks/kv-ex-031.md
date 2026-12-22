# [KV-EX-031] Database or Backup Services Stopped Rapidly on Server

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1489
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Database or Backup Services Stopped Rapidly on Server. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("net.exe", "net1.exe", "sc.exe", "powershell.exe", "pwsh.exe", "systemctl", "service")
| where ProcessCommandLine has_any ("stop", "disable", "kill", "Stop-Service")
| where ProcessCommandLine has_any ("MSSQLSERVER", "MSSQL$", "SQLAgent", "SQLBrowser", "postgresql", "mysql", "mariadb", "mongod", "oracle", "veeam", "backup", "Commvault", "DPM", "wbengine")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved maintenance on database and backup servers must be ticketed and limited to designated operators.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the database or backup services stopped rapidly on server alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the database or backup services stopped rapidly on server event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to database or backup services stopped rapidly on server, then rotate credentials used on the host.
