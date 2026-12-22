# [KV-IA-066] Shortcut File Executing Remote Script or Network Binary

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1204.002, T1059, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT InitialAccess detection for Shortcut File Executing Remote Script or Network Binary using DeviceFileEvents (MITRE ATT&CK T1204.002, T1059, T1562.001), correlating Host (DeviceName); Account (InitiatingProcessAccountName); URL (FileOriginUrl).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`, URL:Url -> `FileOriginUrl`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FileName endswith ".lnk"
| where FolderPath has_any ("\\Downloads\\", "\\Temp\\", "\\Users\\Public\\", "\\Desktop\\")
| where FileOriginUrl has_any ("http://", "https://", "\\\\") or FileOriginReferrerUrl has_any ("http://", "https://") or FileOriginUrl has_any ("http://", "https://")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, FileOriginUrl, FileOriginReferrerUrl, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching shortcut file executing remote script or network binary and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceFileEvents record(s) and pivot on DeviceName, InitiatingProcessAccountName, FileOriginUrl to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting DeviceFileEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
