# [KV-PE-074] Custom Helper Library Registered With Network Shell Utility

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1546.007, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Persistence detection for Custom Helper Library Registered With Network Shell Utility using DeviceRegistryEvents (MITRE ATT&CK T1546.007, T1562.001), correlating Host (DeviceName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\Microsoft\\NetSh"
| where RegistryValueData endswith ".dll"
| where not(RegistryValueData startswith "C:\\Windows\\System32\\") or RegistryValueData has_any ("\\Users\\", "\\Temp\\", "\\Public\\", "\\AppData\\")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved network helper DLLs must be signed and located under System32 with an inventoried helper name.

## Analyst Triage Steps
1. Inspect the triggering DeviceRegistryEvents record(s) and pivot on DeviceName to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting DeviceRegistryEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
