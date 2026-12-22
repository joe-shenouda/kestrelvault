# [KV-LM-004] Executable Written to Remote Administrative SMB Share

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Executable Written to Remote Administrative SMB Share. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "robocopy.exe", "xcopy.exe")
| where ProcessCommandLine has_any ("C$", "ADMIN$", "IPC$")
| where ProcessCommandLine has_any ("copy ", "Copy-Item", ".exe", ".dll", ".ps1", ".bat", ".cmd")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching executable written to remote administrative smb share and record every approved exception in change control.

## Analyst Triage Steps
1. Review the executable written to remote administrative smb share network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for executable written to remote administrative smb share.
