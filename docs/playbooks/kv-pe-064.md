# [KV-PE-064] Image Execution Option Debugger Attached to System Binary

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1546.012
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
NRT Persistence detection for Image Execution Option Debugger Attached to System Binary using DeviceRegistryEvents (MITRE ATT&CK T1546.012), correlating Host (DeviceName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\Image File Execution Options\\"
| where RegistryKey has_any ("sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "cmd.exe", "explorer.exe", "lsass.exe", "winlogon.exe", "consent.exe", "taskmgr.exe")
| where RegistryValueName =~ "Debugger"
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching image execution option debugger attached to system binary and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceRegistryEvents record(s) and pivot on DeviceName to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting DeviceRegistryEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
