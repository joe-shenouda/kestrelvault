# [KV-PE-088] Windows Time Service Provider Library Path Altered

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1547.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Persistence detection for Windows Time Service Provider Library Path Altered using DeviceRegistryEvents (MITRE ATT&CK T1547.003), correlating Host (DeviceName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\W32Time\\TimeProviders\\"
| where RegistryValueName =~ "DllName"
| where not(RegistryValueData endswith "w32time.dll")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching windows time service provider library path altered and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceRegistryEvents record(s) and pivot on DeviceName to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting DeviceRegistryEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
