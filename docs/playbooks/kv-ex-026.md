# [KV-EX-026] SCP or SFTP Transferring Large Archive to External IP

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1048.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
SCP or SFTP Transferring Large Archive to External IP. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("scp.exe", "scp", "sftp.exe", "sftp", "pscp.exe")
| where ProcessCommandLine has_any (".zip", ".7z", ".rar", ".tar", ".gz", ".bak", ".pst")
| where ProcessCommandLine has_any ("@", "scp ", "sftp ", "-P ", "-i ")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching scp or sftp transferring large archive to external ip and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the scp or sftp transferring large archive to external ip alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the scp or sftp transferring large archive to external ip event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to scp or sftp transferring large archive to external ip, then rotate credentials used on the host.
