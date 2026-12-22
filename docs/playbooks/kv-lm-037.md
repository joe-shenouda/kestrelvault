# [KV-LM-037] Directory Host Enumeration Followed by SMB Admin Mount

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Directory Host Enumeration Followed by SMB Admin Mount. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Validate the directory host enumeration followed by smb admin mount directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
