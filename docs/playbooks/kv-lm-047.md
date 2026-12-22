# [KV-LM-047] Non-Admin Workstation Accessing Domain Controller Admin Share

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Non-Admin Workstation Accessing Domain Controller Admin Share. Analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, IP:Address -> `IpAddress`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (5140, 5145)
| where ShareName has_any ("ADMIN$", "C$", "IPC$")
| where not(SubjectUserName endswith "$") and isnotempty(IpAddress)
| where Computer matches regex @"(?i)(^|[-.])(dc\\d*|domaincontroller)([-.]|$)"
| project TimeGenerated, Computer, SubjectUserName, IpAddress, ShareName, RelativeTargetName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Tier-0 administrators and backup service accounts must use named management hosts and be allow-listed by account.

## Analyst Triage Steps
1. Validate the non-admin workstation accessing domain controller admin share directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
