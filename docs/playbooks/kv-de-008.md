# [KV-DE-008] Regsvr32 Fetching Remote Scriptlet Payload

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1218.010
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Regsvr32 Fetching Remote Scriptlet Payload. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "regsvr32.exe"
| where ProcessCommandLine has_any ("scrobj.dll", "http://", "https://", "/i:http", "/i:https")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching regsvr32 fetching remote scriptlet payload and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the regsvr32 fetching remote scriptlet payload alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the regsvr32 fetching remote scriptlet payload event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to regsvr32 fetching remote scriptlet payload, then rotate credentials used on the host.
