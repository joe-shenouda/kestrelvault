# [KV-LM-021] Single Source Triggering NTLM Admin Logons Across Fleet

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1550.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for Single Source Triggering NTLM Admin Logons Across Fleet using DeviceLogonEvents (MITRE ATT&CK T1550.002), correlating IP (RemoteIP); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceLogonEvents`
- **Entity mappings:** IP:Address -> `RemoteIP`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceLogonEvents
| where Timestamp > ago(1h)
| where ActionType =~ "LogonSuccess" and IsLocalAdmin == true and Protocol =~ "NTLM"
| summarize Timestamp = max(Timestamp), Hosts = dcount(DeviceName), HostList = make_set(DeviceName, 5), Logons = count() by RemoteIP, AccountName
| where Hosts >= 5
| project Timestamp, RemoteIP, AccountName, Hosts, HostList, Logons
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved vulnerability scanners and deployment accounts must be allow-listed by account and source host.

## Analyst Triage Steps
1. Inspect the triggering DeviceLogonEvents record(s) and pivot on RemoteIP, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceLogonEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
