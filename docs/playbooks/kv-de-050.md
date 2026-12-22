# [KV-DE-050] System Proxy Auto-Config Modified to Unknown Host

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1090
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
System Proxy Auto-Config Modified to Unknown Host. Analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has_any ("\\Internet Settings", "\\ProxySettingsPerUser")
| where RegistryValueName has_any ("AutoConfigURL", "AutoDetect", "ProxyEnable", "ProxyServer")
| where RegistryValueData has_any ("http://", "https://", "AutoConfigURL", ".pac", "ProxyServer")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Enterprise proxy changes must be delivered by signed management policy with an approved PAC URL.

## Analyst Triage Steps
1. Review the system proxy auto-config modified to unknown host network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for system proxy auto-config modified to unknown host.
