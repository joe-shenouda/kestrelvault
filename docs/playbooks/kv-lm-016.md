# [KV-LM-016] Endpoint Running Internal SOCKS Proxy Listener

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1572
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT LateralMovement detection for Endpoint Running Internal SOCKS Proxy Listener using DeviceProcessEvents (MITRE ATT&CK T1572), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("chisel.exe", "socat.exe", "plink.exe", "ssh.exe", "python.exe", "python3", "gost.exe", "3proxy.exe")
| where ProcessCommandLine has_any ("socks", "-D ", "socks5", "proxy", "-L ", "tunnel")
| where ProcessCommandLine has_any ("listener", "-l ", "bind", "0.0.0.0", "127.0.0.1")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Developer tunnels and approved proxy clients require a signed binary and named user exception.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
