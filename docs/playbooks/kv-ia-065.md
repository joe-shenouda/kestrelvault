# [KV-IA-065] Suspicious Command Executed via Run Dialog After Browser Activity

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1204.002, T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Suspicious Command Executed via Run Dialog After Browser Activity. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where InitiatingProcessFileName =~ "explorer.exe"
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "msiexec.exe")
| where ProcessCommandLine has_any ("http://", "https://", "\\Temp\\", "\\Downloads\\", "-enc", "FromBase64String", "DownloadString")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching suspicious command executed via run dialog after browser activity and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the suspicious command executed via run dialog after browser activity alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the suspicious command executed via run dialog after browser activity event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to suspicious command executed via run dialog after browser activity, then rotate credentials used on the host.
