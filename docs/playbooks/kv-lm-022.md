# [KV-LM-022] Unapproved Configuration Manager Script Pushed Broadly

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1072
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Unapproved Configuration Manager Script Pushed Broadly. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Hosts = dcount(DeviceName), Executions = count(), SampleHost = any(DeviceName), SampleAccount = any(AccountName), SampleCommand = any(ProcessCommandLine) by FileName, InitiatingProcessFileName
| where Hosts >= 5
| project Timestamp = now(), FileName, InitiatingProcessFileName, Hosts, Executions, SampleHost, SampleAccount, SampleCommand
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Configuration Manager software deployment packages must be signed off by endpoint engineering before broad execution.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unapproved configuration manager script pushed broadly alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unapproved configuration manager script pushed broadly event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unapproved configuration manager script pushed broadly, then rotate credentials used on the host.
