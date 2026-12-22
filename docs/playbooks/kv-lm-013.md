# [KV-LM-013] WMI Provider Host Spawning Encoded Command Output

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1059.001, T1027, T1047
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
WMI Provider Host Spawning Encoded Command Output. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where InitiatingProcessFileName =~ "WmiPrvSE.exe"
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "mshta.exe", "rundll32.exe")
| where ProcessCommandLine has_any ("-enc", "EncodedCommand", "/Q", "/c", "2>&1", "FromBase64String", "cmd.exe /Q")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved WMI inventory scripts must be signed and run from the configuration-management service account.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the wmi provider host spawning encoded command output alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the wmi provider host spawning encoded command output event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to wmi provider host spawning encoded command output, then rotate credentials used on the host.
