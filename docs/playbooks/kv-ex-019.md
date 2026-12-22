# [KV-EX-019] High-Volume Sensitive Document Copy to Removable Media

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1052.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for High-Volume Sensitive Document Copy to Removable Media using DeviceFileEvents (MITRE ATT&CK T1052.001), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where Timestamp > ago(1h)
| where ActionType in~ ("FileCreated", "FileRenamed")
| where FolderPath matches regex @"^[D-Zd-z]:\\"
| where FileName matches regex @"(?i)\.(docx?|xlsx?|pptx?|pdf|csv|zip|7z|rar|bak|sql|pst|key)$"
| summarize Timestamp = max(Timestamp), Files = dcount(FileName), CopyOps = count(), Folders = dcount(FolderPath), SampleName = any(FileName) by DeviceName, AccountName = InitiatingProcessAccountName
| where Files >= 25 or CopyOps >= 50
| project Timestamp, DeviceName, AccountName, Files, CopyOps, Folders, SampleName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup and offline-transfer workflows must use encrypted managed media and documented host exceptions.

## Analyst Triage Steps
1. Inspect the triggering DeviceFileEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceFileEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
