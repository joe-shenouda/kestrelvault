# [KV-CA-059] Browser Launched With Remote Debugging Port for Cookie Access

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1539
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Browser Launched With Remote Debugging Port for Cookie Access. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "vivaldi.exe")
| where ProcessCommandLine has_any ("--remote-debugging-port", "--remote-debugging-pipe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow only approved browser automation accounts that launch Chrome or Edge with remote debugging enabled.

## Analyst Triage Steps
1. Review the browser launched with remote debugging port for cookie access network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for browser launched with remote debugging port for cookie access.
