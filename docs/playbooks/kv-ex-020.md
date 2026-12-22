# [KV-EX-020] Unapproved Consumer Cloud Sync Client Installed

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unapproved Consumer Cloud Sync Client Installed. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the unapproved consumer cloud sync client installed alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate unapproved consumer cloud sync client installed and determine scope.

## Containment Steps
1. Contain the affected entity associated with unapproved consumer cloud sync client installed using the least disruptive control and preserve evidence.
2. Remediate the root cause for unapproved consumer cloud sync client installed, rotate exposed credentials, and document the validation outcome.
