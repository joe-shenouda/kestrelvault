# [KV-LM-023] Group Policy Modified to Push Immediate Scheduled Task

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1053.005, T1484.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for Group Policy Modified to Push Immediate Scheduled Task using SecurityEvent (MITRE ATT&CK T1053.005, T1484.001), correlating Account (SubjectUserName); Host (Computer).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 5136
| where ObjectType has_any ("groupPolicyContainer", "Group Policy Container")
| where Properties has_any ("Scheduled Tasks", "ImmediateTask", "ScheduledTask", "Task", "msFTA")
| project TimeGenerated, Computer, SubjectUserName, ObjectName, ObjectType, OperationType, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Group Policy changes must be linked to an approved GPO change ticket and originate from tier-0 administration hosts.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on SubjectUserName, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
