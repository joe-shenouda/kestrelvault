# [KV-LM-039] Single SSH Key Authenticating Across Unrelated Linux VMs

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1552.004, T1021.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for Single SSH Key Authenticating Across Unrelated Linux VMs using DeviceLogonEvents (MITRE ATT&CK T1552.004, T1021.004), correlating Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceLogonEvents`
- **Entity mappings:** Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceLogonEvents
| where Timestamp > ago(1h)
| where ActionType =~ "LogonSuccess" and Protocol =~ "Ssh"
| summarize Timestamp = max(Timestamp), Hosts = dcount(DeviceName), HostList = make_set(DeviceName, 5), Logons = count() by AccountName
| where Hosts >= 5
| project Timestamp, AccountName, Hosts, HostList, Logons
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved automation accounts using SSH keys across a documented fleet should be excluded by account name.

## Analyst Triage Steps
1. Inspect the triggering DeviceLogonEvents record(s) and pivot on AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceLogonEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
