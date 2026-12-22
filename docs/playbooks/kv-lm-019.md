# [KV-LM-019] WinRM Session Originating From Non-Windows Host

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1562.001, T1021.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for WinRM Session Originating From Non-Windows Host using DeviceNetworkEvents (MITRE ATT&CK T1562.001, T1021.006), correlating IP (RemoteIP).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** IP:Address -> `RemoteIP`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where Timestamp > ago(1h)
| where ActionType =~ "InboundConnectionAccepted"
| where LocalPort in (5985, 5986)
| where isnotempty(RemoteIP) and ipv4_is_private(RemoteIP) == false
| summarize Timestamp = max(Timestamp), Sessions = count(), Hosts = dcount(DeviceName), HostList = make_set(DeviceName, 5) by RemoteIP
| where Sessions >= 3
| project Timestamp, RemoteIP, Sessions, Hosts, HostList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Published WinRM relays need a documented external address exception approved by network security.

## Analyst Triage Steps
1. Inspect the triggering DeviceNetworkEvents record(s) and pivot on RemoteIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceNetworkEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
