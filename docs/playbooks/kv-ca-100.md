# [KV-CA-100] Unplanned Modification or Replication Access on KRBTGT Account

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1558.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Unplanned Modification or Replication Access on KRBTGT Account. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4662, 4738, 5136)
| where ObjectName has "krbtgt" or TargetUserName =~ "krbtgt"
| project TimeGenerated, Computer, EventID, SubjectUserName, TargetUserName, ObjectName, ObjectType, OperationType, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unplanned modification or replication access on krbtgt account and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the unplanned modification or replication access on krbtgt account directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
