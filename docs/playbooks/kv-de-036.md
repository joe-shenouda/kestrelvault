# [KV-DE-036] Bulk Dismissal of High-Risk User Alerts in Entra ID

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled DefenseEvasion detection for Bulk Dismissal of High-Risk User Alerts in Entra ID using AuditLogs (MITRE ATT&CK T1562.001), correlating Account (Actor); IP (ActorIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Dismiss user risk", "Dismiss risky user", "Dismiss risk detection", "Confirm user compromised")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetUser = tostring(TargetResources[0].userPrincipalName)
| summarize TimeGenerated = max(TimeGenerated), Dismissals = count(), Targets = dcount(TargetUser) by Actor, ActorIP
| where Dismissals >= 3
| project TimeGenerated, Actor, ActorIP, Dismissals, Targets
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Risk dismissals must be justified by the identity security team and preserved in the investigation record.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs record(s) and pivot on Actor, ActorIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
