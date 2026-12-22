# [KV-DE-050] System Proxy Auto-Config Modified to Unknown Host

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1090
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT DefenseEvasion detection for System Proxy Auto-Config Modified to Unknown Host using DeviceRegistryEvents (MITRE ATT&CK T1090), correlating Host (DeviceName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has_any ("\\Internet Settings", "\\ProxySettingsPerUser")
| where RegistryValueName has_any ("AutoConfigURL", "AutoDetect", "ProxyEnable", "ProxyServer")
| where RegistryValueData has_any ("http://", "https://", "AutoConfigURL", ".pac", "ProxyServer")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Enterprise proxy changes must be delivered by signed management policy with an approved PAC URL.

## Analyst Triage Steps
1. Inspect the triggering DeviceRegistryEvents record(s) and pivot on DeviceName to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting DeviceRegistryEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
