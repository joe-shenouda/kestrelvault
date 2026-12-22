# [KV-IA-053] External OneDrive Share Download Correlated With Endpoint Launch

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for External OneDrive Share Download Correlated With Endpoint Launch using DeviceFileEvents (MITRE ATT&CK T1566.002), correlating Host (DeviceName); Account (InitiatingProcessAccountName); URL (FileOriginUrl).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`, URL:Url -> `FileOriginUrl`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where Timestamp > ago(1h)
| where FileOriginUrl has_any ("sharepoint.com", "1drv.ms", "onedrive.live.com")
| where FolderPath has_any ("\\Downloads\\", "\\Temp\\", "\\Users\\Public\\")
| where FileName matches regex @"(?i)\.(zip|7z|rar|iso|img|exe|dll|js|vbs|lnk|hta|ps1)$"
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, FileOriginUrl, InitiatingProcessFileName, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude browser-driven downloads from sanctioned OneDrive sync roots and managed file-sharing portals.

## Analyst Triage Steps
1. Inspect the triggering DeviceFileEvents record(s) and pivot on DeviceName, InitiatingProcessAccountName, FileOriginUrl to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting DeviceFileEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
