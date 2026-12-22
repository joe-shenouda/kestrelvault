# [KV-LM-035] RMM Tool Launching Shells Across Multiple Internal Hosts

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1219
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for RMM Tool Launching Shells Across Multiple Internal Hosts using DeviceProcessEvents (MITRE ATT&CK T1219), correlating Host (SampleHost); Account (SampleAccount).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `SampleHost`, Account:FullName -> `SampleAccount`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where InitiatingProcessFileName in~ ("AnyDesk.exe", "ScreenConnect.ClientService.exe", "RustDesk.exe", "AteraAgent.exe", "MeshAgent.exe", "Splashtop.exe", "TeamViewer.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe")
| summarize Timestamp = max(Timestamp), Hosts = dcount(DeviceName), Executions = count(), SampleHost = any(DeviceName), SampleAccount = any(AccountName), SampleCommand = any(ProcessCommandLine) by InitiatingProcessFileName, FileName
| where Hosts >= 3
| project Timestamp, InitiatingProcessFileName, FileName, Hosts, Executions, SampleHost, SampleAccount, SampleCommand
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved RMM tools may spawn shells only for documented support workflows and inventoried endpoints.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on SampleHost, SampleAccount to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
