# [KV-PE-065] Logon Shell or Userinit Configuration Altered

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1547.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Persistence detection for Logon Shell or Userinit Configuration Altered using DeviceRegistryEvents (MITRE ATT&CK T1547.004), correlating Host (DeviceName).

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
1. Inspect the triggering DeviceRegistryEvents record(s) and pivot on DeviceName to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting DeviceRegistryEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
