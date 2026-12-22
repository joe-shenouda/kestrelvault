# [KV-LM-050] Direct Server RDP Connection Bypassing Approved Jumpbox

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for Direct Server RDP Connection Bypassing Approved Jumpbox using DeviceLogonEvents (MITRE ATT&CK T1021.001), correlating Host (DeviceName); IP (RemoteIP); Account (AccountName).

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
| summarize Timestamp = max(Timestamp), Logons = count() by DeviceName, RemoteIP, AccountName
| project Timestamp, DeviceName, RemoteIP, AccountName, Logons
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add approved jump-box egress addresses to kv_trusted_ips and document any exception to the jump-box policy.

## Analyst Triage Steps
1. Inspect the triggering DeviceLogonEvents record(s) and pivot on DeviceName, RemoteIP, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceLogonEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
