# [KV-PE-068] Custom Security Support Provider Registered on Endpoint

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1547.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Custom Security Support Provider Registered on Endpoint. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\Control\\Lsa"
| where RegistryValueName in~ ("Security Packages", "Authentication Packages", "Notification Packages")
| where isnotempty(RegistryValueData)
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved SSP or authentication packages must be signed by Microsoft or an allow-listed vendor and inventoried.

## Analyst Triage Steps
1. Review the custom security support provider registered on endpoint network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for custom security support provider registered on endpoint.
