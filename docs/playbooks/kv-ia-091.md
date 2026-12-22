# [KV-IA-091] RDP Client Launching Downloaded Connection File to External Host

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1133
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
RDP Client Launching Downloaded Connection File to External Host. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "mstsc.exe"
| where ProcessCommandLine has ".rdp"
| where ProcessCommandLine has_any ("\\Downloads\\", "\\Temp\\", "http://", "https://", "\\Users\\Public\\")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, FolderPath
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching rdp client launching downloaded connection file to external host and record every approved exception in change control.

## Analyst Triage Steps
1. Review the rdp client launching downloaded connection file to external host network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for rdp client launching downloaded connection file to external host.
