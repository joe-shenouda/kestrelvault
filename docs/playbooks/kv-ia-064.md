# [KV-IA-064] Archive Extractor Launching Script or Living-off-the-Land Binary

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1204.002, T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Archive Extractor Launching Script or Living-off-the-Land Binary. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("7z.exe", "7zG.exe", "WinRAR.exe", "unrar.exe", "tar.exe", "zip.exe")
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "curl.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching archive extractor launching script or living-off-the-land binary and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the archive extractor launching script or living-off-the-land binary alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the archive extractor launching script or living-off-the-land binary event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to archive extractor launching script or living-off-the-land binary, then rotate credentials used on the host.
