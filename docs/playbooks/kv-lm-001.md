# [KV-LM-001] PsExec or Remote Service Execution Across Endpoints

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Status:** `production` (`v1.0.0`)

## Description
PsExec or Remote Service Execution Across Endpoints. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("psexec.exe", "psexesvc.exe", "paexec.exe", "paexecsvc.exe", "PsExec64.exe")
    or (FileName =~ "sc.exe" and ProcessCommandLine has "\\\\" and ProcessCommandLine has "create")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Sanctioned remote administration servers and signed deployment tools require a named host exception.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the psexec or remote service execution across endpoints alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the psexec or remote service execution across endpoints event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to psexec or remote service execution across endpoints, then rotate credentials used on the host.
