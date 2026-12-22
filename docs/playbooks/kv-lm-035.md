# [KV-LM-035] RMM Tool Launching Shells Across Multiple Internal Hosts

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1219
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
RMM Tool Launching Shells Across Multiple Internal Hosts. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Hosts = dcount(DeviceName), Executions = count(), SampleHost = any(DeviceName), SampleAccount = any(AccountName), SampleCommand = any(ProcessCommandLine) by InitiatingProcessFileName, FileName
| where Hosts >= 3
| project Timestamp = now(), InitiatingProcessFileName, FileName, Hosts, Executions, SampleHost, SampleAccount, SampleCommand
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved RMM tools may spawn shells only for documented support workflows and inventoried endpoints.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the rmm tool launching shells across multiple internal hosts alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the rmm tool launching shells across multiple internal hosts event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to rmm tool launching shells across multiple internal hosts, then rotate credentials used on the host.
