# [KV-IA-095] Unapproved Atera or TacticalRMM Agent Deployment

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1219
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT InitialAccess detection for Unapproved Atera or TacticalRMM Agent Deployment using DeviceProcessEvents (MITRE ATT&CK T1219), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("AteraAgent.exe", "AteraAgent.msi", "TacticalRMM.exe", "tacticalrmm.exe", "MeshAgent.exe", "meshagent.exe")
    or ProcessCommandLine has_any ("AteraAgent", "TacticalRMM", "MeshAgent")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unapproved atera or tacticalrmm agent deployment and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
