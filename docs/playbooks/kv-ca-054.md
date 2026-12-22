# [KV-CA-054] Volume Shadow Copy Created to Extract Directory Database

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1003.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Volume Shadow Copy Created to Extract Directory Database. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("vssadmin.exe", "wmic.exe", "powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("create shadow", "shadowcopy call create", "Win32_ShadowCopy")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching volume shadow copy created to extract directory database and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the volume shadow copy created to extract directory database directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
