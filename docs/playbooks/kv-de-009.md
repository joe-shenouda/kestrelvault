# [KV-DE-009] Certutil Invoked to Download or Decode Payload

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1140, T1105
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
NRT DefenseEvasion detection for Certutil Invoked to Download or Decode Payload using DeviceProcessEvents (MITRE ATT&CK T1140, T1105), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "certutil.exe"
| where ProcessCommandLine has_any ("-urlcache", "-split", "-decode", "-decodehex", "-verifyctl", "http://", "https://")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching certutil invoked to download or decode payload and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
