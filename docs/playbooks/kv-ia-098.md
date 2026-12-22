# [KV-IA-098] Remote Access Gateway Spawning Unexpected System Shell

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Remote Access Gateway Spawning Unexpected System Shell. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("vpnui.exe", "vpnagent.exe", "openvpn.exe", "openvpn-gui.exe", "wireguard.exe", "tailscaled.exe", "GlobalProtect.exe", "PanGPS.exe", "vpncli.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "certutil.exe", "curl.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude signed VPN posture-check plugins by hash and documented child-process lineage.

## Analyst Triage Steps
1. Review the remote access gateway spawning unexpected system shell network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for remote access gateway spawning unexpected system shell.
