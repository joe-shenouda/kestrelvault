# [KV-IA-097] Suspicious User-Space Tunneling Proxy Execution

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1572
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Suspicious User-Space Tunneling Proxy Execution. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("chisel.exe", "frpc.exe", "frps.exe", "ligolo.exe", "ligolo-ng.exe", "socat.exe", "wstunnel.exe", "plink.exe")
    or (ProcessCommandLine has_any ("chisel", "ligolo", "frpc", "wstunnel") and ProcessCommandLine has_any ("socks", "tunnel", "-R ", "-L ", "proxy"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, FolderPath
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching suspicious user-space tunneling proxy execution and record every approved exception in change control.

## Analyst Triage Steps
1. Review the suspicious user-space tunneling proxy execution network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for suspicious user-space tunneling proxy execution.
