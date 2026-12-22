# [KV-IA-074] Script Execution Mimicking Browser Update Filename

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1204.002, T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Script Execution Mimicking Browser Update Filename. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName matches regex @"(?i)(chrome|edge|firefox|browser)[_-]?update"
    or (FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe", "rundll32.exe")
        and ProcessCommandLine has_any ("chrome_update", "edge_update", "firefox_update", "browser_update"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, FolderPath
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching script execution mimicking browser update filename and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the script execution mimicking browser update filename alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the script execution mimicking browser update filename event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to script execution mimicking browser update filename, then rotate credentials used on the host.
