# [KV-DE-028] Bulk Deletion of Defender Custom Block Indicators

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001, T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled DefenseEvasion detection for Bulk Deletion of Defender Custom Block Indicators using CloudAppEvents (MITRE ATT&CK T1562.001, T1485), correlating Account (Actor); IP (SourceIP).

## Required Telemetry
- **Connectors:** Microsoft Defender for Cloud Apps
- **Tables:** `CloudAppEvents`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `SourceIP`

## Detection Query (KQL)
```kql
CloudAppEvents
| where Timestamp > ago(1h)
| where ActionType has_any ("DeleteIndicator", "IndicatorDeleted", "RemoveIndicator", "DeleteCustomIndicator", "SetIndicator")
| extend Actor = tostring(AccountObjectId), SourceIP = tostring(IPAddress), ApplicationName = tostring(Application)
| summarize TimeGenerated = max(Timestamp), Deletions = count(), Indicators = dcount(ObjectId), Types = dcount(ObjectType) by Actor, SourceIP, ApplicationName
| where Deletions >= 3
| project TimeGenerated, Actor, SourceIP, ApplicationName, Deletions, Indicators, Types
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Register approved threat-intelligence automation accounts in kv_approved_automation before enabling this rule.

## Analyst Triage Steps
1. Inspect the triggering CloudAppEvents record(s) and pivot on Actor, SourceIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting CloudAppEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
