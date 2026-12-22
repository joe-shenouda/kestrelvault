# [KV-IA-096] Silent Installation of Remote Support MSI From Temp Path

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1218.007, T1219
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT InitialAccess detection for Silent Installation of Remote Support MSI From Temp Path using DeviceProcessEvents (MITRE ATT&CK T1218.007, T1219), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "msiexec.exe"
| where ProcessCommandLine has_any ("/q", "/qn", "/quiet")
| where ProcessCommandLine has_any ("\\Temp\\", "\\Downloads\\", "\\Users\\Public\\")
| where ProcessCommandLine has_any ("AnyDesk", "ScreenConnect", "Atera", "RustDesk", "Splashtop", "TeamViewer", "TacticalRMM", "Zoho")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow approved RMM deployments only when launched by the signed software-deployment service account.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
