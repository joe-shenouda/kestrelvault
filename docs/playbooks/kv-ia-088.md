# [KV-IA-088] Unauthorized Mesh VPN Client Installed on Corporate Endpoint

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1219
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized Mesh VPN Client Installed on Corporate Endpoint. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("tailscale.exe", "tailscaled.exe", "tailscale-ipn.exe", "zerotier-one_x64.exe", "zerotier-cli.bat", "zerotier-cli")
| where FileName in~ ("tailscaled.exe", "zerotier-one_x64.exe", "tailscale-ipn.exe") or ProcessCommandLine has_any ("up", "install", "service", "start", "network")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unauthorized mesh vpn client installed on corporate endpoint and record every approved exception in change control.

## Analyst Triage Steps
1. Review the unauthorized mesh vpn client installed on corporate endpoint network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for unauthorized mesh vpn client installed on corporate endpoint.
