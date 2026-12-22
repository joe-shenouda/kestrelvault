# [KV-EX-004] Rapid Mass File Modification Indicative of Ransomware

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1486
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Detects rapid modification, renaming, or creation of 100+ user document/database files across 5+ folders by a single non-allowlisted process within 1 hour, indicative of ransomware encryption.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where Timestamp > ago(1h)
| where ActionType in~ ("FileModified", "FileRenamed", "FileCreated")
| where InitiatingProcessFileName !in~ ("OneDrive.exe", "Teams.exe", "git.exe", "msiexec.exe", "TiWorker.exe", "MsMpEng.exe", "TrustedInstaller.exe", "Code.exe")
| where FileName matches regex @"(?i)\.(docx?|xlsx?|pptx?|pdf|jpe?g|png|zip|txt|csv|sql|bak)$"
| summarize Timestamp = max(Timestamp), ModifiedFiles = count(), DistinctNames = dcount(FileName), Folders = dcount(FolderPath) by DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName
| where ModifiedFiles >= 100 and Folders >= 5
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ModifiedFiles, DistinctNames, Folders
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved bulk migration and backup software must be allow-listed by signed binary and change window.

## Analyst Triage Steps
1. Inspect the InitiatingProcessFileName signature, parent process tree, and command line in DeviceProcessEvents on the affected DeviceName.
2. Check affected FolderPath entries for newly appended unknown file extensions or ransom notes (README/DECRYPT files) and correlate with KV-EX-001/002/003 recovery-tampering alerts.

## Containment Steps
1. Immediately isolate the endpoint via Microsoft Defender for Endpoint to halt encryption and SMB share propagation.
2. Disable the mapped AccountName, preserve volatile memory and process artifacts, and verify offline/immutable backup integrity before recovery.
