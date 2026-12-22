# [KV-LM-022] Unapproved Configuration Manager Script Pushed Broadly

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1072
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for Unapproved Configuration Manager Script Pushed Broadly using DeviceProcessEvents (MITRE ATT&CK T1072), correlating Host (SampleHost); Account (SampleAccount).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `SampleHost`, Account:FullName -> `SampleAccount`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where InitiatingProcessFileName in~ ("CcmExec.exe", "smsexec.exe", "SMSAgentHost.exe")
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe")
| summarize Timestamp = max(Timestamp), Hosts = dcount(DeviceName), Executions = count(), SampleHost = any(DeviceName), SampleAccount = any(AccountName), SampleCommand = any(ProcessCommandLine) by FileName, InitiatingProcessFileName
| where Hosts >= 5
| project Timestamp, FileName, InitiatingProcessFileName, Hosts, Executions, SampleHost, SampleAccount, SampleCommand
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Configuration Manager software deployment packages must be signed off by endpoint engineering before broad execution.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on SampleHost, SampleAccount to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
