# [KV-PE-030] On-Premises Privileged Group Membership Change Synced to Cloud

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
On-Premises Privileged Group Membership Change Synced to Cloud. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the on-premises privileged group membership change synced to cloud alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate on-premises privileged group membership change synced to cloud and determine scope.

## Containment Steps
1. Contain the affected entity associated with on-premises privileged group membership change synced to cloud using the least disruptive control and preserve evidence.
2. Remediate the root cause for on-premises privileged group membership change synced to cloud, rotate exposed credentials, and document the validation outcome.
