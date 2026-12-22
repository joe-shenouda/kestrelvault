# [KV-IA-097] Suspicious User-Space Tunneling Proxy Execution

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1572
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT InitialAccess detection for Suspicious User-Space Tunneling Proxy Execution using DeviceProcessEvents (MITRE ATT&CK T1572), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("chisel.exe", "frpc.exe", "frps.exe", "ligolo.exe", "ligolo-ng.exe", "socat.exe", "wstunnel.exe", "plink.exe")
    or (ProcessCommandLine has_any ("chisel", "ligolo", "frpc", "wstunnel") and ProcessCommandLine has_any ("socks", "tunnel", "-R ", "-L ", "proxy"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, FolderPath
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching suspicious user-space tunneling proxy execution and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
