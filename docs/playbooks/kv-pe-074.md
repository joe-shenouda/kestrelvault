# [KV-PE-074] Custom Helper Library Registered With Network Shell Utility

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1546.007, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Custom Helper Library Registered With Network Shell Utility. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\Microsoft\\NetSh"
| where RegistryValueData endswith ".dll"
| where not(RegistryValueData startswith "C:\\Windows\\System32\\") or RegistryValueData has_any ("\\Users\\", "\\Temp\\", "\\Public\\", "\\AppData\\")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved network helper DLLs must be signed and located under System32 with an inventoried helper name.

## Analyst Triage Steps
1. Review the custom helper library registered with network shell utility network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for custom helper library registered with network shell utility.
