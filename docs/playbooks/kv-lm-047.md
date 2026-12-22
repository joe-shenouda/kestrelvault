# [KV-LM-047] Non-Admin Workstation Accessing Domain Controller Admin Share

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for Non-Admin Workstation Accessing Domain Controller Admin Share using SecurityEvent (MITRE ATT&CK T1021.002, T1570), correlating Account (SubjectUserName); IP (IpAddress); Host (Computer).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, IP:Address -> `IpAddress`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (5140, 5145)
| where ShareName has_any ("ADMIN$", "C$", "IPC$")
| where not(SubjectUserName endswith "$") and isnotempty(IpAddress)
| where Computer matches regex @"(?i)(^|[-.])(dc\\d*|domaincontroller)([-.]|$)"
| project TimeGenerated, Computer, SubjectUserName, IpAddress, ShareName, RelativeTargetName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Tier-0 administrators and backup service accounts must use named management hosts and be allow-listed by account.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on SubjectUserName, IpAddress, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
