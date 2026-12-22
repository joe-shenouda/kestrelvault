# [KV-EX-020] Unapproved Consumer Cloud Sync Client Installed

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Exfiltration detection for Unapproved Consumer Cloud Sync Client Installed using DeviceProcessEvents (MITRE ATT&CK T1567.002), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("Dropbox.exe", "DropboxUpdate.exe", "GoogleDriveFS.exe", "GoogleDriveSync.exe", "OneDriveSetup.exe", "BoxSync.exe", "Box.exe", "pCloud.exe", "MEGAsync.exe", "iCloudDrive.exe", "Nextcloud.exe", "ownCloud.exe")
| where ProcessCommandLine has_any ("/install", "/silent", "install", "setup", "startup") or InitiatingProcessFileName in~ ("explorer.exe", "cmd.exe", "powershell.exe", "msiexec.exe", "chrome.exe", "msedge.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved corporate sync clients must be deployed through management tooling and registered in the software catalog.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
