# [KV-EX-019] High-Volume Sensitive Document Copy to Removable Media

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1052.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
High-Volume Sensitive Document Copy to Removable Media. Analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where Timestamp > ago(1h)
| where ActionType in~ ("FileCreated", "FileRenamed")
| where FolderPath matches regex @"^[D-Zd-z]:\\"
| where FileName matches regex @"(?i)\.(docx?|xlsx?|pptx?|pdf|csv|zip|7z|rar|bak|sql|pst|key)$"
| summarize Files = dcount(FileName), CopyOps = count(), Folders = dcount(FolderPath), SampleName = any(FileName) by DeviceName, AccountName = InitiatingProcessAccountName
| where Files >= 25 or CopyOps >= 50
| project Timestamp = now(), DeviceName, AccountName, Files, CopyOps, Folders, SampleName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved backup and offline-transfer workflows must use encrypted managed media and documented host exceptions.

## Analyst Triage Steps
1. Review the high-volume sensitive document copy to removable media alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate high-volume sensitive document copy to removable media and determine scope.

## Containment Steps
1. Contain the affected entity associated with high-volume sensitive document copy to removable media using the least disruptive control and preserve evidence.
2. Remediate the root cause for high-volume sensitive document copy to removable media, rotate exposed credentials, and document the validation outcome.
