# [KV-IA-071] Executable Launched Directly From Mail Attachment Cache

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.001, T1204.002, T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Executable Launched Directly From Mail Attachment Cache. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("OUTLOOK.EXE", "olk.exe")
| where FolderPath has_any ("Content.Outlook", "\\INetCache\\", "\\Temporary Internet Files\\")
| where FileName matches regex @"(?i)\.(exe|dll|scr|com|bat|cmd|ps1|vbs|js|hta|lnk)$"
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching executable launched directly from mail attachment cache and record every approved exception in change control.

## Analyst Triage Steps
1. Review the delivered message or click tied to executable launched directly from mail attachment cache for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the executable launched directly from mail attachment cache lure.
