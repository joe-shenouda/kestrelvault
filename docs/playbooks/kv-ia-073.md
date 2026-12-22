# [KV-IA-073] Unsigned Executable Launched From Downloads With Network Beaconing

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT InitialAccess detection for Unsigned Executable Launched From Downloads With Network Beaconing using DeviceNetworkEvents (MITRE ATT&CK T1562.001), correlating Host (DeviceName); Account (AccountName).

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
1. Inspect the triggering DeviceNetworkEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting DeviceNetworkEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
