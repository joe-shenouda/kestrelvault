# [KV-LM-041] PowerShell Invoke-Command Targeting Remote Subnet

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
PowerShell Invoke-Command Targeting Remote Subnet. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("Invoke-Command", "icm ", "-Session", "-ComputerName")
| where ProcessCommandLine has_any ("10.", "172.", "192.168.", "-ComputerName", "-Session")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved administration workstations using PowerShell remoting against managed server subnets need a scoped exception.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the powershell invoke-command targeting remote subnet alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the powershell invoke-command targeting remote subnet event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to powershell invoke-command targeting remote subnet, then rotate credentials used on the host.
