# [KV-IA-095] Unapproved Atera or TacticalRMM Agent Deployment

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1219
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unapproved Atera or TacticalRMM Agent Deployment. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("AteraAgent.exe", "AteraAgent.msi", "TacticalRMM.exe", "tacticalrmm.exe", "MeshAgent.exe", "meshagent.exe")
    or ProcessCommandLine has_any ("AteraAgent", "TacticalRMM", "MeshAgent")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unapproved atera or tacticalrmm agent deployment and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unapproved atera or tacticalrmm agent deployment alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unapproved atera or tacticalrmm agent deployment event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unapproved atera or tacticalrmm agent deployment, then rotate credentials used on the host.
