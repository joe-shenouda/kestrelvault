# [KV-IA-087] VS Code Dev Tunnel Started on Non-Developer Workstation

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1572
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
VS Code Dev Tunnel Started on Non-Developer Workstation. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("code.exe", "code-tunnel.exe", "devtunnel.exe")
| where FileName =~ "code-tunnel.exe" or ProcessCommandLine has_any ("tunnel", "devtunnel", "--port", "port forward")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching vs code dev tunnel started on non-developer workstation and record every approved exception in change control.

## Analyst Triage Steps
1. Review the vs code dev tunnel started on non-developer workstation network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for vs code dev tunnel started on non-developer workstation.
