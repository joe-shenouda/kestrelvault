# [KV-DE-043] MSBuild Executing Inline Task From Non-Dev Path

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1127.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT DefenseEvasion detection for MSBuild Executing Inline Task From Non-Dev Path using DeviceProcessEvents (MITRE ATT&CK T1127.001), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "msbuild.exe"
| where ProcessCommandLine has_any ("UsingTask", "CodeTaskFactory", "RoslynCodeTaskFactory", "InlineTask", "TaskFactory")
| where ProcessCommandLine has_any ("\\Temp\\", "\\Users\\Public\\", "\\Downloads\\", "\\AppData\\", "/tmp/")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, FolderPath
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Developer build farms should be excluded by hostname or service account and use signed project files.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
