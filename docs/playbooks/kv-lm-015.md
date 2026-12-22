# [KV-LM-015] Remote Desktop Shadowing Initiated Without Consent

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1098.001, T1021.001, T1563.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT LateralMovement detection for Remote Desktop Shadowing Initiated Without Consent using DeviceProcessEvents (MITRE ATT&CK T1098.001, T1021.001, T1563.002), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("mstsc.exe", "shadow.exe")
| where ProcessCommandLine has_any ("/shadow:", "/control", "/noConsent", "/noconsent", "/v:")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Helpdesk shadowing with explicit user consent may be allow-listed by support account and host group.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
