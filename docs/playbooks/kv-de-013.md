# [KV-DE-013] System Binary Name Executed Outside System32 Directory

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1036.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT DefenseEvasion detection for System Binary Name Executed Outside System32 Directory using DeviceProcessEvents (MITRE ATT&CK T1036.005), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe", "winlogon.exe", "explorer.exe", "taskhostw.exe", "spoolsv.exe")
| where not(FolderPath startswith "C:\\Windows\\")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching system binary name executed outside system32 directory and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
