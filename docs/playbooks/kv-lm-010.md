# [KV-LM-010] Single Internal Host Sweeping SSH Across Subnet

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1562.001, T1021.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for Single Internal Host Sweeping SSH Across Subnet using DeviceNetworkEvents (MITRE ATT&CK T1562.001, T1021.004), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where Timestamp > ago(1h)
| where ActionType =~ "ConnectionSuccess" and RemotePort == 22
| where InitiatingProcessFileName in~ ("ssh.exe", "ssh", "plink.exe", "putty.exe", "python.exe", "python3", "nmap.exe")
| summarize Timestamp = max(Timestamp), DistinctHosts = dcount(RemoteIP), HostList = make_set(RemoteIP, 5), Attempts = count() by DeviceName, AccountName = InitiatingProcessAccountName
| where DistinctHosts >= 10
| project Timestamp, DeviceName, AccountName, DistinctHosts, HostList, Attempts
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved configuration-management and vulnerability-scanning hosts require a named device exception.

## Analyst Triage Steps
1. Inspect the triggering DeviceNetworkEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceNetworkEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
