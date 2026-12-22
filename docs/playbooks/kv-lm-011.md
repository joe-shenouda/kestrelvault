# [KV-LM-011] Rapid Mounting of Multiple Remote Network Shares

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1562.001, T1021.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
NRT LateralMovement detection for Rapid Mounting of Multiple Remote Network Shares using DeviceProcessEvents (MITRE ATT&CK T1562.001, T1021.002, T1570), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("net.exe", "net1.exe")
| where ProcessCommandLine has "use" and ProcessCommandLine has_any ("\\\\", "/persistent")
| summarize Timestamp = max(Timestamp), Mounts = count(), Commands = make_set(ProcessCommandLine, 3) by DeviceName, AccountName
| where Mounts >= 3
| project Timestamp, DeviceName, AccountName, Mounts, Commands
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching rapid mounting of multiple remote network shares and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
