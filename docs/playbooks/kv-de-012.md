# [KV-DE-012] Hidden PowerShell Window Executing Encoded Command

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1059.001, T1027
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Hidden PowerShell Window Executing Encoded Command. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-w hidden", "-windowstyle hidden", "-nop", "-noni", "-NonInteractive")
| where ProcessCommandLine has_any ("-enc", "-encodedcommand", "FromBase64String")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching hidden powershell window executing encoded command and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the hidden powershell window executing encoded command alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the hidden powershell window executing encoded command event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to hidden powershell window executing encoded command, then rotate credentials used on the host.
