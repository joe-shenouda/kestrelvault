# [KV-IA-099] Inbound WinRM Management Session From External Network

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1562.001, T1021.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Inbound WinRM Management Session From External Network. The rule analyzes DeviceNetworkEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, IP:Address -> `RemoteIP`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where ActionType =~ "InboundConnectionAccepted"
| where LocalPort in (5985, 5986)
| where isnotempty(RemoteIP) and ipv4_is_private(RemoteIP) == false
| project Timestamp, DeviceName, RemoteIP, RemotePort = LocalPort, LocalIP, Protocol, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Publish approved WinRM relay addresses to a scoped allow-list and block 5985/5986 at the perimeter by default.

## Analyst Triage Steps
1. Review the inbound winrm management session from external network network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for inbound winrm management session from external network.
