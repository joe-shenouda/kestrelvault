# [KV-PE-081] Linux Shell Initialization Script Modified With Network Command

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1546.004, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Linux Shell Initialization Script Modified With Network Command. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("sh", "bash", "tee", "sed", "echo", "cat")
| where ProcessCommandLine has_any ("~/.bashrc", "~/.bash_profile", "~/.zshrc", "/etc/profile", "/etc/bash.bashrc")
| where ProcessCommandLine has_any ("curl ", "wget ", "http://", "https://", "base64", "/dev/tcp", "nc ")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching linux shell initialization script modified with network command and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the linux shell initialization script modified with network command alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the linux shell initialization script modified with network command event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to linux shell initialization script modified with network command, then rotate credentials used on the host.
