# [KV-PE-061] New Local User Created and Added to Administrators Group

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1136.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
New Local User Created and Added to Administrators Group. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("net.exe", "net1.exe", "powershell.exe", "pwsh.exe", "cmd.exe")
| where ProcessCommandLine has_any ("New-LocalUser", "user /add", "net user")
| where ProcessCommandLine has_any ("Administrators", "administrators", "Add-LocalGroupMember", "localgroup")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching new local user created and added to administrators group and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the new local user created and added to administrators group activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to new local user created and added to administrators group.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with new local user created and added to administrators group, and block confirmed malicious infrastructure.
