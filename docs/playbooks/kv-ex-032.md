# [KV-EX-032] Multiple Ransom Note Filenames Written Across Folders

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1486
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
NRT Exfiltration detection for Multiple Ransom Note Filenames Written Across Folders using DeviceFileEvents (MITRE ATT&CK T1486), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where ActionType in~ ("FileCreated", "FileRenamed")
| where FileName matches regex @"(?i)(readme|read_me|decrypt|restore|recover|how_to|ransom|unlock).*\.(txt|html|hta|rtf)$"
| summarize Timestamp = max(Timestamp), Files = count(), Folders = dcount(FolderPath), SampleName = any(FileName) by DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName
| where Files >= 3 and Folders >= 2
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, Files, Folders, SampleName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Ransomware canaries and tabletop exercises must use a documented test host and marker filename.

## Analyst Triage Steps
1. Inspect the triggering DeviceFileEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceFileEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
