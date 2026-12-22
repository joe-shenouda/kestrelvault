# [KV-DE-011] Host Firewall Profile Disabled via Command Line

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Host Firewall Profile Disabled via Command Line. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("netsh.exe", "powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("advfirewall set", "state off", "Set-NetFirewallProfile", "-Enabled False", "firewall disable")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching host firewall profile disabled via command line and record every approved exception in change control.

## Analyst Triage Steps
1. Review the host firewall profile disabled via command line network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for host firewall profile disabled via command line.
