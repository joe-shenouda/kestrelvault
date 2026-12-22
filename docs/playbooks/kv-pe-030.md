# [KV-PE-030] On-Premises Privileged Group Membership Change Synced to Cloud

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for On-Premises Privileged Group Membership Change Synced to Cloud using SecurityEvent (MITRE ATT&CK T1098.003), correlating Account (MemberName); Host (Computer).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `MemberName`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4728, 4732, 4756)
| where TargetUserName has_any ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators", "Privileged")
| project TimeGenerated, Computer, EventID, Activity, SubjectUserName, MemberName, MemberSid, TargetUserName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved privileged group changes must flow through the AD change process on designated tier-0 administration hosts.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on MemberName, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
