# [KV-CA-094] Host Configured With Unconstrained Kerberos Delegation

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1558.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Host Configured With Unconstrained Kerberos Delegation. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 5136
| where ObjectType has_any ("computer", "user")
| where Properties has_any ("TRUSTED_FOR_DELEGATION", "Unconstrained", "0x80000", "524288")
| project TimeGenerated, Computer, SubjectUserName, ObjectName, ObjectType, OperationType, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching host configured with unconstrained kerberos delegation and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the host configured with unconstrained kerberos delegation change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
