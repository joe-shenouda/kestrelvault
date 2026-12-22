# [KV-IA-090] Successful Remote Desktop Logon From Public Internet IP

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1133
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Successful Remote Desktop Logon From Public Internet IP. The rule analyzes DeviceLogonEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the successful remote desktop logon from public internet ip alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate successful remote desktop logon from public internet ip and determine scope.

## Containment Steps
1. Contain the affected entity associated with successful remote desktop logon from public internet ip using the least disruptive control and preserve evidence.
2. Remediate the root cause for successful remote desktop logon from public internet ip, rotate exposed credentials, and document the validation outcome.
