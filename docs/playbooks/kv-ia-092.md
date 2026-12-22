# [KV-IA-092] Unauthorized TeamViewer Session Initiated on Endpoint

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1219
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized TeamViewer Session Initiated on Endpoint. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("TeamViewer.exe", "TeamViewer_Service.exe", "TeamViewer_Desktop.exe")
| where InitiatingProcessFileName !in~ ("TeamViewer.exe", "TeamViewer_Service.exe") or FolderPath has_any ("\\Users\\Public\\", "\\Temp\\", "\\Downloads\\", "\\ProgramData\\")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unauthorized teamviewer session initiated on endpoint and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the unauthorized teamviewer session initiated on endpoint activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to unauthorized teamviewer session initiated on endpoint.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with unauthorized teamviewer session initiated on endpoint, and block confirmed malicious infrastructure.
