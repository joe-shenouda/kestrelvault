# [KV-LM-049] Workstation Accessing Hypervisor Management Interface

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for Workstation Accessing Hypervisor Management Interface using DeviceNetworkEvents (MITRE ATT&CK T1562.001), correlating Host (DeviceName); Account (AccountName); IP (RemoteIP).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`, IP:Address -> `RemoteIP`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where Timestamp > ago(1h)
| where ActionType =~ "ConnectionSuccess"
| where RemoteUrl has_any ("vmware", "vcenter", "esxi", "hyper-v", "hyperv", "proxmox", "xen", "nutanix") or (RemotePort in (9443, 8006, 5985, 5986) and InitiatingProcessFileName in~ ("chrome.exe", "msedge.exe", "firefox.exe", "powershell.exe", "pwsh.exe", "curl.exe", "wsmprovhost.exe"))
| summarize Timestamp = max(Timestamp), Connections = count(), Targets = dcount(RemoteUrl), HostList = make_set(RemoteUrl, 5) by DeviceName, AccountName = InitiatingProcessAccountName, RemoteIP
| project Timestamp, DeviceName, AccountName, RemoteIP, Connections, Targets, HostList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved virtualization administrators should connect from dedicated management virtual desktops with named accounts.

## Analyst Triage Steps
1. Inspect the triggering DeviceNetworkEvents record(s) and pivot on DeviceName, AccountName, RemoteIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceNetworkEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
