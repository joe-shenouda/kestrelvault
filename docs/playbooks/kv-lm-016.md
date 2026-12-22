# [KV-LM-016] Endpoint Running Internal SOCKS Proxy Listener

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1572
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Endpoint Running Internal SOCKS Proxy Listener. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("chisel.exe", "socat.exe", "plink.exe", "ssh.exe", "python.exe", "python3", "gost.exe", "3proxy.exe")
| where ProcessCommandLine has_any ("socks", "-D ", "socks5", "proxy", "-L ", "tunnel")
| where ProcessCommandLine has_any ("listener", "-l ", "bind", "0.0.0.0", "127.0.0.1")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Developer tunnels and approved proxy clients require a signed binary and named user exception.

## Analyst Triage Steps
1. Review the endpoint running internal socks proxy listener network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for endpoint running internal socks proxy listener.
