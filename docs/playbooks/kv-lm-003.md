# [KV-LM-003] PowerShell Remoting Initiated From Non-Admin Workstation

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
NRT LateralMovement detection for PowerShell Remoting Initiated From Non-Admin Workstation using DeviceProcessEvents (MITRE ATT&CK T1021.006), correlating Host (DeviceName); Account (AccountName).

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
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
