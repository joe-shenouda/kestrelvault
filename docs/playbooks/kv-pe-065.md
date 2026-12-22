# [KV-PE-065] Logon Shell or Userinit Configuration Altered

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1547.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Logon Shell or Userinit Configuration Altered. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\Windows NT\\CurrentVersion\\Winlogon"
| where RegistryValueName in~ ("Shell", "Userinit")
| where RegistryValueData has_any ("cmd.exe", "powershell", "wscript", "mshta", "\\Temp\\", "\\Public\\", "\\AppData\\", "\\Users\\")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Management agents that alter Winlogon should use documented signed components and be allow-listed by exact value.

## Analyst Triage Steps
1. Verify with the account owner whether the logon shell or userinit configuration altered activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to logon shell or userinit configuration altered.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with logon shell or userinit configuration altered, and block confirmed malicious infrastructure.
