# [KV-IA-037] Sudden Surge in Admin Consent Requests for Unknown App

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Sudden Surge in Admin Consent Requests for Unknown App. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Requests = count(), IPs = dcount(tostring(InitiatedBy.user.ipAddress)) by Actor, AppName
| where Requests >= 3
| project TimeGenerated = now(), Actor, AppName, Requests, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching sudden surge in admin consent requests for unknown app and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the sudden surge in admin consent requests for unknown app activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to sudden surge in admin consent requests for unknown app.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with sudden surge in admin consent requests for unknown app, and block confirmed malicious infrastructure.
