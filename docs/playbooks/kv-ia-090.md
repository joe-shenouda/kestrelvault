# [KV-IA-090] Successful Remote Desktop Logon From Public Internet IP

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1133
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT InitialAccess detection for Successful Remote Desktop Logon From Public Internet IP using DeviceLogonEvents (MITRE ATT&CK T1133), correlating Host (DeviceName); Account (AccountName); IP (RemoteIP).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceLogonEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`, IP:Address -> `RemoteIP`

## Detection Query (KQL)
```kql
DeviceLogonEvents
| where ActionType =~ "LogonSuccess"
| where LogonType in~ ("RemoteInteractive", "10", "RemoteInteractive")
| where isnotempty(RemoteIP) and ipv4_is_private(RemoteIP) == false
| project Timestamp, DeviceName, AccountName, RemoteIP, LogonType, Protocol, ActionType, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow-list sanctioned jump hosts and vendor support IPs after confirming remote-access ownership.

## Analyst Triage Steps
1. Inspect the triggering DeviceLogonEvents record(s) and pivot on DeviceName, AccountName, RemoteIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting DeviceLogonEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
