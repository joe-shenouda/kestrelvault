# [KV-EX-045] Multiple Virtual Machines Force-Stopped via PowerShell

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1489
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Multiple Virtual Machines Force-Stopped via PowerShell. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("Stop-AzVM", "Stop-AzureRmVM", "Stop-VM") and ProcessCommandLine has "-Force"
| summarize Commands = count() by DeviceName, AccountName
| where Commands >= 3
| project Timestamp = now(), DeviceName, AccountName, Commands
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved lab teardown scripts must run under a dedicated service account and be scoped to non-production subscriptions.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the multiple virtual machines force-stopped via powershell alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the multiple virtual machines force-stopped via powershell event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to multiple virtual machines force-stopped via powershell, then rotate credentials used on the host.
