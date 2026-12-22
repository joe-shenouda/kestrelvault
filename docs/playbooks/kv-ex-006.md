# [KV-EX-006] Archiver Compressing Sensitive Directories in Temp

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1560.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Exfiltration detection for Archiver Compressing Sensitive Directories in Temp using DeviceProcessEvents (MITRE ATT&CK T1560.001), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("7z.exe", "7zG.exe", "WinRAR.exe", "rar.exe", "tar.exe", "zip.exe")
| where ProcessCommandLine has_any ("\\Temp\\", "/tmp/", "\\Users\\Public\\", "\\ProgramData\\")
| where ProcessCommandLine has_any ("\\Users\\", "\\Documents\\", "\\Desktop\\", "\\Finance\\", "\\HR\\", "\\Legal\\", "-mx", "-mhe")
| where ProcessCommandLine has_any (" a ", "a -", "-a ", "compress", "-cf")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup archivers should write to a documented backup share and run under a dedicated service account.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
