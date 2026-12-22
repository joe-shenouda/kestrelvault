# [KV-DE-049] Container Process Invoking Host Namespace Entry

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1611
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT DefenseEvasion detection for Container Process Invoking Host Namespace Entry using DeviceProcessEvents (MITRE ATT&CK T1611), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("nsenter", "nsenter.exe", "runc", "runc.exe", "docker", "docker.exe", "kubectl", "kubectl.exe", "crictl", "crictl.exe")
| where ProcessCommandLine has_any ("nsenter", "--net=/proc/1/ns/net", "--mnt=/proc/1/ns/mnt", "--pid=/proc/1/ns/pid", "--target 1", "hostPID", "/proc/1/root", "privileged")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Break-glass container debugging is restricted to approved maintenance windows and named platform engineers.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
