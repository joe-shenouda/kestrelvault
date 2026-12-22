# [KV-LM-003] PowerShell Remoting Initiated From Non-Admin Workstation

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
PowerShell Remoting Initiated From Non-Admin Workstation. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe", "winrs.exe", "wsmprovhost.exe")
| where ProcessCommandLine has_any ("Enter-PSSession", "New-PSSession", "Invoke-Command", "-ComputerName", "winrs -r:", "wsman")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved tier-0 administration jump hosts and automation service accounts can be allow-listed by DeviceName and account.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the powershell remoting initiated from non-admin workstation alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the powershell remoting initiated from non-admin workstation event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to powershell remoting initiated from non-admin workstation, then rotate credentials used on the host.
