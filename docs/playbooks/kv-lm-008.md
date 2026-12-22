# [KV-LM-008] Workstation Initiating RDP Connections to Multiple Peers

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.001, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Workstation Initiating RDP Connections to Multiple Peers. Analyzes DeviceNetworkEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where Timestamp > ago(1h)
| where ActionType =~ "ConnectionSuccess"
| where InitiatingProcessFileName =~ "mstsc.exe"
| summarize Peers = dcount(RemoteIP), RemoteIPs = make_set(RemoteIP, 5), Connections = count() by DeviceName, AccountName = InitiatingProcessAccountName
| where Peers >= 3
| project Timestamp = now(), DeviceName, AccountName, Peers, RemoteIPs, Connections
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Helpdesk and jump-host workstations with approved multi-server RDP scope should be allow-listed by device name.

## Analyst Triage Steps
1. Review the workstation initiating rdp connections to multiple peers network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for workstation initiating rdp connections to multiple peers.
