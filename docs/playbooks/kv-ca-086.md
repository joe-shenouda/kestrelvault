# [KV-CA-086] Group Managed Service Account Password Read From Unusual Host

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Group Managed Service Account Password Read From Unusual Host. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4662
| where Properties has "msDS-ManagedPassword"
| summarize Reads = count(), Targets = dcount(ObjectName) by SubjectUserName, Computer
| where Reads >= 3
| project TimeGenerated = now(), SubjectUserName, Computer, Reads, Targets
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching group managed service account password read from unusual host and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the group managed service account password read from unusual host alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the group managed service account password read from unusual host event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to group managed service account password read from unusual host, then rotate credentials used on the host.
