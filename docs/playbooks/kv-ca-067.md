# [KV-CA-067] Network Utility Exporting Cleartext Wireless Profile Keys

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Network Utility Exporting Cleartext Wireless Profile Keys. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "netsh.exe"
| where ProcessCommandLine has "wlan"
| where ProcessCommandLine has_any ("key=clear", "show profile", "name=*")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching network utility exporting cleartext wireless profile keys and record every approved exception in change control.

## Analyst Triage Steps
1. Review the network utility exporting cleartext wireless profile keys network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for network utility exporting cleartext wireless profile keys.
