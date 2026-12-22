# [KV-PE-069] Unauthorized Port Monitor Library Registered in Print Spooler

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1547.010
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized Port Monitor Library Registered in Print Spooler. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\Control\\Print\\Monitors\\"
| where RegistryValueName has_any ("Driver", "Monitor") or RegistryValueName has "Driver"
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved print monitors should be signed by the printer vendor and listed by registry key and DLL hash.

## Analyst Triage Steps
1. Review the unauthorized port monitor library registered in print spooler network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for unauthorized port monitor library registered in print spooler.
