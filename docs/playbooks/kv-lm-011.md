# [KV-LM-011] Rapid Mounting of Multiple Remote Network Shares

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Status:** `production` (`v1.0.0`)

## Description
Rapid Mounting of Multiple Remote Network Shares. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("net.exe", "net1.exe")
| where ProcessCommandLine has "use" and ProcessCommandLine has_any ("\\\\", "/persistent")
| summarize Mounts = count(), Commands = make_set(ProcessCommandLine, 3) by DeviceName, AccountName
| where Mounts >= 3
| project Timestamp = now(), DeviceName, AccountName, Mounts, Commands
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching rapid mounting of multiple remote network shares and record every approved exception in change control.

## Analyst Triage Steps
1. Review the rapid mounting of multiple remote network shares network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for rapid mounting of multiple remote network shares.
