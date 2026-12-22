# [KV-DE-031] Bulk Dismissal of High-Severity Defender Cloud Alerts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled DefenseEvasion detection for Bulk Dismissal of High-Severity Defender Cloud Alerts using SecurityAlert (MITRE ATT&CK T1562.001), correlating CloudApplication (ProductName).

## Required Telemetry
- **Connectors:** Microsoft Sentinel
- **Tables:** `SecurityAlert`
- **Entity mappings:** CloudApplication:AppId -> `ProductName`

## Detection Query (KQL)
```kql
SecurityAlert
| where TimeGenerated > ago(1h)
| where Status =~ "Dismissed" and AlertSeverity in~ ("High", "Critical")
| summarize TimeGenerated = max(TimeGenerated), DismissedAlerts = count(), Rules = dcount(AlertName), Entities = dcount(CompromisedEntity) by ProductName
| where DismissedAlerts >= 5
| project TimeGenerated, ProductName, DismissedAlerts, Rules, Entities
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Bulk alert triage must use documented suppression workflows instead of dismissing high-severity alerts.

## Analyst Triage Steps
1. Inspect the triggering SecurityAlert record(s) and pivot on ProductName to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting SecurityAlert evidence for incident response, and add vetted exclusions only after owner sign-off.
