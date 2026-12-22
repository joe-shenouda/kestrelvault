# [KV-IA-036] Multiple Users Consenting to Identical New App Within 1 Hour

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Multiple Users Consenting to Identical New App Within 1 Hour using AuditLogs (MITRE ATT&CK T1528, T1078.004), correlating CloudApplication (AppName); Account (SampleUser).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** CloudApplication:AppId -> `AppName`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName has_any ("Consent to application", "Add OAuth2PermissionGrant", "Add delegated permission grant")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), AppName = tostring(TargetResources[0].displayName)
| where isnotempty(Actor) and isnotempty(AppName)
| summarize TimeGenerated = max(TimeGenerated), Consents = count(), Users = dcount(Actor), UserList = make_set(Actor, 5) by AppName
| where Users >= 3
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, AppName, SampleUser, Consents, Users
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow-list approved bulk-consent applications in kv_approved_oauth_apps and document the approval owner.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs record(s) and pivot on AppName, SampleUser to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
