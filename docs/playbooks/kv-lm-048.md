# [KV-LM-048] Unusual Interactive Logon to Enterprise Backup Server

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Unusual Interactive Logon to Enterprise Backup Server. Analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4624 and LogonType == 10
| where Computer has_any ("BACKUP", "Backup", "backup", "VEEAM", "Veeam", "Commvault", "DPM")
| project TimeGenerated, Computer, TargetUserName, IpAddress, Workstation, LogonType
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup administrators connecting from documented jump hosts need an account and source IP exception.

## Analyst Triage Steps
1. Review the unusual interactive logon to enterprise backup server alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate unusual interactive logon to enterprise backup server and determine scope.

## Containment Steps
1. Contain the affected entity associated with unusual interactive logon to enterprise backup server using the least disruptive control and preserve evidence.
2. Remediate the root cause for unusual interactive logon to enterprise backup server, rotate exposed credentials, and document the validation outcome.
