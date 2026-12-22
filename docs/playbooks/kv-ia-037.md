# [KV-IA-037] Sudden Surge in Admin Consent Requests for Unknown App

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Sudden Surge in Admin Consent Requests for Unknown App using AuditLogs (MITRE ATT&CK T1528, T1078.004), correlating Account (Actor); CloudApplication (AppName).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, CloudApplication:AppId -> `AppName`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Admin consent", "Consent to application")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), AppName = tostring(TargetResources[0].displayName)
| where isnotempty(Actor) and isnotempty(AppName)
| summarize TimeGenerated = max(TimeGenerated), Requests = count(), IPs = dcount(tostring(InitiatedBy.user.ipAddress)) by Actor, AppName
| where Requests >= 3
| project TimeGenerated, Actor, AppName, Requests, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching sudden surge in admin consent requests for unknown app and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs record(s) and pivot on Actor, AppName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
