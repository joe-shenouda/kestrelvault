# [KV-CA-051] Non-Browser Process Accessing Browser Credential Database

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Near-real-time detection of non-browser executables targeting stored browser login databases.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FileName in~ ("Login Data", "Web Data", "logins.json", "key4.db")
| where InitiatingProcessFileName !in~ ("chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "MsMpEng.exe")
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FolderPath, FileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude sanctioned endpoint backup or DLP agent binaries by signed path.

## Analyst Triage Steps
1. Inspect InitiatingProcessCommandLine and outbound network activity from DeviceName.

## Containment Steps
1. Isolate endpoint and rotate browser-stored credentials and active cloud tokens.
