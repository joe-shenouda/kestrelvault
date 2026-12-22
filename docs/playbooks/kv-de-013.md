# [KV-DE-013] System Binary Name Executed Outside System32 Directory

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1036.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
System Binary Name Executed Outside System32 Directory. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe", "winlogon.exe", "explorer.exe", "taskhostw.exe", "spoolsv.exe")
| where not(FolderPath startswith "C:\\Windows\\")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching system binary name executed outside system32 directory and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the system binary name executed outside system32 directory directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
