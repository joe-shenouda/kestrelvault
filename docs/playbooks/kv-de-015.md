# [KV-DE-015] Unsigned Kernel Driver Loaded on Protected Endpoint

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1014
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
NRT DefenseEvasion detection for Unsigned Kernel Driver Loaded on Protected Endpoint using DeviceImageLoadEvents (MITRE ATT&CK T1014), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceImageLoadEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceImageLoadEvents
| where FileName endswith ".sys"
| where FolderPath has_any ("\\Temp\\", "\\Users\\Public\\", "\\AppData\\", "\\Downloads\\", "\\ProgramData\\")
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved third-party drivers must be signed by Microsoft attestation and installed from a managed driver store.

## Analyst Triage Steps
1. Inspect the triggering DeviceImageLoadEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting DeviceImageLoadEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
