# [KV-LM-050] Direct Server RDP Connection Bypassing Approved Jumpbox

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Direct Server RDP Connection Bypassing Approved Jumpbox. Analyzes DeviceLogonEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceLogonEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, IP:Address -> `RemoteIP`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
DeviceLogonEvents
| where Timestamp > ago(1h)
| where ActionType =~ "LogonSuccess" and LogonType in~ ("RemoteInteractive", "10")
| where isnotempty(RemoteIP) and RemoteIP !in (TrustedIPs)
| where DeviceName matches regex @"(?i)(^|[-.])(srv|server|dc\\d*|app|sql)([-.]|$)"
| summarize Logons = count() by DeviceName, RemoteIP, AccountName
| project Timestamp = now(), DeviceName, RemoteIP, AccountName, Logons
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add approved jump-box egress addresses to kv_trusted_ips and document any exception to the jump-box policy.

## Analyst Triage Steps
1. Review the direct server rdp connection bypassing approved jumpbox network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for direct server rdp connection bypassing approved jumpbox.
