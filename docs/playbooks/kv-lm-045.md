# [KV-LM-045] Build Agent Executing Commands Against Internal Network

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1562.001, T1021.007
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for Build Agent Executing Commands Against Internal Network using DeviceProcessEvents (MITRE ATT&CK T1562.001, T1021.007), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where InitiatingProcessFileName in~ ("Runner.Worker.exe", "Agent.Listener.exe", "VsoAgent.exe", "TfsAgent.exe", "java.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "psexec.exe", "winrs.exe", "ssh.exe", "curl.exe", "nmap.exe")
| where ProcessCommandLine has_any ("\\\\", "10.", "172.", "192.168.", "ssh ", "psexec", "nmap", "http://", "https://")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Build agents are restricted to deployment targets; approved network segments and commands need pipeline-owner sign-off.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
