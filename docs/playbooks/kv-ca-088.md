# [KV-CA-088] Service Principal Name Attached to Standard User for Ticket Capture

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1558.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Service Principal Name Attached to Standard User for Ticket Capture. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 5136
| where ObjectType has "User" or ObjectType =~ "User"
| where Properties has_any ("servicePrincipalName", "SPN")
| project TimeGenerated, Computer, SubjectUserName, ObjectName, ObjectType, OperationType, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching service principal name attached to standard user for ticket capture and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the service principal name attached to standard user for ticket capture directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
