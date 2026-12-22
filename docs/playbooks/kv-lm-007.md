# [KV-LM-007] DCOM Application Spawning Shell on Remote Endpoint

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
DCOM Application Spawning Shell on Remote Endpoint. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where InitiatingProcessFileName =~ "mmc.exe"
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Signed MMC management packs that legitimately invoke administrative scripts require a vendor-scoped exception.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the dcom application spawning shell on remote endpoint alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the dcom application spawning shell on remote endpoint event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to dcom application spawning shell on remote endpoint, then rotate credentials used on the host.
