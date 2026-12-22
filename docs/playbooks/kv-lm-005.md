# [KV-LM-005] Scheduled Task Created Remotely via Schtasks

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1053.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Scheduled Task Created Remotely via Schtasks. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "schtasks.exe"
| where ProcessCommandLine has "/create"
| where ProcessCommandLine has_any ("/s ", "/s\t", "/S ", "/ru", "/rp")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching scheduled task created remotely via schtasks and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the scheduled task created remotely via schtasks alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the scheduled task created remotely via schtasks event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to scheduled task created remotely via schtasks, then rotate credentials used on the host.
