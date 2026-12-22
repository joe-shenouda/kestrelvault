# [KV-IA-099] Inbound WinRM Management Session From External Network

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1562.001, T1021.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT InitialAccess detection for Inbound WinRM Management Session From External Network using DeviceNetworkEvents (MITRE ATT&CK T1562.001, T1021.006), correlating Host (DeviceName); IP (RemoteIP).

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
1. Inspect the triggering DeviceNetworkEvents record(s) and pivot on DeviceName, RemoteIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting DeviceNetworkEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
