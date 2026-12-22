# [KV-CA-092] Automated Sweep of SYSVOL Policies for Legacy Credentials

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Automated Sweep of SYSVOL Policies for Legacy Credentials. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 5145
| where ShareName has "SYSVOL"
| where RelativeTargetName has_any ("Groups.xml", "Services.xml", "ScheduledTasks.xml", "Registry.xml", "cpassword")
| summarize Reads = count(), Files = dcount(RelativeTargetName), FileList = make_set(RelativeTargetName, 5) by SubjectUserName, IpAddress
| where Reads >= 3
| project TimeGenerated = now(), SubjectUserName, IpAddress, Reads, Files, FileList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Domain controllers replicating SYSVOL need a machine-account exception documented by the AD team.

## Analyst Triage Steps
1. Compare the automated sweep of sysvol policies for legacy credentials change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
