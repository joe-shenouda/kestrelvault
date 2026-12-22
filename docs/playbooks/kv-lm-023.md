# [KV-LM-023] Group Policy Modified to Push Immediate Scheduled Task

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1053.005, T1484.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Group Policy Modified to Push Immediate Scheduled Task. Analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Collect the process tree, command line, and signed parent for the group policy modified to push immediate scheduled task alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the group policy modified to push immediate scheduled task event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to group policy modified to push immediate scheduled task, then rotate credentials used on the host.
