# [KV-LM-034] Unapproved VNC Connection Between Internal Endpoints

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1562.001, T1021.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT LateralMovement detection for Unapproved VNC Connection Between Internal Endpoints using DeviceNetworkEvents (MITRE ATT&CK T1562.001, T1021.005), correlating Host (DeviceName); Account (AccountName); IP (RemoteIP).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`, IP:Address -> `RemoteIP`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where ActionType =~ "ConnectionSuccess"
| where RemotePort in (5900, 5901, 5902, 5800) or LocalPort in (5900, 5901, 5902)
| where InitiatingProcessFileName has_any ("vnc", "VNC", "tvn", "winvnc")
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, RemoteIP, RemotePort, LocalPort, ActionType
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Sanctioned IT support VNC sessions must originate from an approved management host and use a named account.

## Analyst Triage Steps
1. Inspect the triggering DeviceNetworkEvents record(s) and pivot on DeviceName, AccountName, RemoteIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceNetworkEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
