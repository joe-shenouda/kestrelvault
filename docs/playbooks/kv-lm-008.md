# [KV-LM-008] Workstation Initiating RDP Connections to Multiple Peers

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.001, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for Workstation Initiating RDP Connections to Multiple Peers using DeviceNetworkEvents (MITRE ATT&CK T1021.001, T1562.001), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where Timestamp > ago(1h)
| where ActionType =~ "ConnectionSuccess"
| where InitiatingProcessFileName =~ "mstsc.exe"
| summarize Timestamp = max(Timestamp), Peers = dcount(RemoteIP), RemoteIPs = make_set(RemoteIP, 5), Connections = count() by DeviceName, AccountName = InitiatingProcessAccountName
| where Peers >= 3
| project Timestamp, DeviceName, AccountName, Peers, RemoteIPs, Connections
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Helpdesk and jump-host workstations with approved multi-server RDP scope should be allow-listed by device name.

## Analyst Triage Steps
1. Inspect the triggering DeviceNetworkEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceNetworkEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
