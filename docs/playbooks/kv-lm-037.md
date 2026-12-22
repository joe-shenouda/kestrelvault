# [KV-LM-037] Directory Host Enumeration Followed by SMB Admin Mount

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for Directory Host Enumeration Followed by SMB Admin Mount using DeviceProcessEvents, SecurityEvent (MITRE ATT&CK T1021.002, T1570), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR, Windows Security Events via AMA
- **Tables:** `DeviceProcessEvents`, `SecurityEvent`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
let LDAPEnum = SecurityEvent
| where TimeGenerated > ago(2h)
| where EventID in (1644, 4662)
| where Properties has_any ("objectClass", "member", "servicePrincipalName", "user", "group")
| summarize EnumTime = max(TimeGenerated) by SubjectUserName = tolower(SubjectUserName)
| where isnotempty(SubjectUserName);
DeviceProcessEvents
| where Timestamp > ago(1h)
| where FileName in~ ("net.exe", "net1.exe", "cmd.exe", "powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("net use", "net view", "C$", "ADMIN$", "IPC$")
| where ProcessCommandLine has_any ("\\\\", "net use", "net view")
| extend Actor = tolower(AccountName)
| join kind=inner (LDAPEnum) on $left.Actor == $right.SubjectUserName
| where Timestamp between (EnumTime .. (EnumTime + 2h)) and Timestamp >= EnumTime
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, EnumTime
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Directory inventory and backup products that enumerate LDAP before SMB access need a named service-account exception.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents, SecurityEvent record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceProcessEvents, SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
