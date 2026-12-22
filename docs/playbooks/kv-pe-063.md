# [KV-PE-063] COM Registration Redirected to Unsigned User-Writable Library

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1546.015
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time detection of user-hive COM InprocServer32 registrations pointing to user-writable paths.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where ActionType == "RegistryValueSet"
| where RegistryKey has "\\Software\\Classes\\CLSID\\" and RegistryKey has_any ("InprocServer32", "LocalServer32")
| where RegistryValueData has_any ("\\Users\\", "\\AppData\\", "\\ProgramData\\", "\\Temp\\")
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, RegistryKey, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude signed per-user application installers (e.g., Teams or OneDrive updaters).

## Analyst Triage Steps
1. Inspect the DLL or executable referenced in RegistryValueData for digital signature validity.

## Containment Steps
1. Delete the hijacked CLSID key and quarantine the referenced payload.
