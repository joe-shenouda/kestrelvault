# [KV-LM-049] Workstation Accessing Hypervisor Management Interface

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Workstation Accessing Hypervisor Management Interface. Analyzes DeviceNetworkEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Connections = count(), Targets = dcount(RemoteUrl), HostList = make_set(RemoteUrl, 5) by DeviceName, AccountName = InitiatingProcessAccountName, RemoteIP
| project Timestamp = now(), DeviceName, AccountName, RemoteIP, Connections, Targets, HostList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved virtualization administrators should connect from dedicated management virtual desktops with named accounts.

## Analyst Triage Steps
1. Review the workstation accessing hypervisor management interface alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate workstation accessing hypervisor management interface and determine scope.

## Containment Steps
1. Contain the affected entity associated with workstation accessing hypervisor management interface using the least disruptive control and preserve evidence.
2. Remediate the root cause for workstation accessing hypervisor management interface, rotate exposed credentials, and document the validation outcome.
