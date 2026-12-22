# [KV-IA-073] Unsigned Executable Launched From Downloads With Network Beaconing

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unsigned Executable Launched From Downloads With Network Beaconing. The rule analyzes DeviceNetworkEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where ActionType =~ "ConnectionSuccess"
| where InitiatingProcessFolderPath has "\\Downloads\\"
| where InitiatingProcessFileName endswith ".exe"
| where RemotePort in (80, 443, 8080, 8443)
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteIP, RemotePort, RemoteUrl
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude approved software deployment downloads by signed hash and known update domains.

## Analyst Triage Steps
1. Review the unsigned executable launched from downloads with network beaconing network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for unsigned executable launched from downloads with network beaconing.
