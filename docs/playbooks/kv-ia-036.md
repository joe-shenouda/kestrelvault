# [KV-IA-036] Multiple Users Consenting to Identical New App Within 1 Hour

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Multiple Users Consenting to Identical New App Within 1 Hour. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Consents = count(), Users = dcount(Actor), UserList = make_set(Actor, 5) by AppName
| where Users >= 3
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), AppName, SampleUser, Consents, Users
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow-list approved bulk-consent applications in kv_approved_oauth_apps and document the approval owner.

## Analyst Triage Steps
1. Verify with the account owner whether the multiple users consenting to identical new app within 1 hour activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to multiple users consenting to identical new app within 1 hour.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with multiple users consenting to identical new app within 1 hour, and block confirmed malicious infrastructure.
