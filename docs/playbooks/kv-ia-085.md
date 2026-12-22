# [KV-IA-085] Unauthorized Ngrok Reverse Tunnel Established on Endpoint

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1572
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Unauthorized Ngrok Reverse Tunnel Established on Endpoint. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "ngrok.exe"
| where ProcessCommandLine has_any ("http", "tcp", "tls", "start", "tunnel")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unauthorized ngrok reverse tunnel established on endpoint and record every approved exception in change control.

## Analyst Triage Steps
1. Review the unauthorized ngrok reverse tunnel established on endpoint network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for unauthorized ngrok reverse tunnel established on endpoint.
