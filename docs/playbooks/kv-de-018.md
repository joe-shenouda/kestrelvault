# [KV-DE-018] Endpoint Security Sensor Service Stopped or Tampered

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
NRT DefenseEvasion detection for Endpoint Security Sensor Service Stopped or Tampered using DeviceProcessEvents (MITRE ATT&CK T1562.001), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("net.exe", "net1.exe", "sc.exe", "powershell.exe", "pwsh.exe", "cmd.exe")
| where ProcessCommandLine has_any ("stop", "disable", "delete", "Stop-Service", "Set-Service", "sc stop", "sc delete")
| where ProcessCommandLine has_any ("WinDefend", "wdNisSvc", "Sense", "MsMpEng", "CrowdStrike", "csagent", "SentinelAgent", "SplunkForwarder", "Sysmon", "elastic-agent", "xagt")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching endpoint security sensor service stopped or tampered and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
