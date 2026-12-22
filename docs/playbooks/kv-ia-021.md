# [KV-IA-021] Unverified OAuth App Granted Mailbox Permissions

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Alerts when a user consents to a non-approved application requesting mail read or send scopes.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`

## Detection Query (KQL)
```kql
let ApprovedApps = _GetWatchlist('kv_approved_oauth_apps') | project AppDisplayName = tostring(AppDisplayName);
AuditLogs
| where TimeGenerated > ago(1h) and OperationName == "Consent to application" and Result == "success"
| extend UserPrincipalName = tostring(InitiatedBy.user.userPrincipalName), AppName = tostring(TargetResources[0].displayName)
| where AppName !in~ (ApprovedApps)
| mv-expand Prop = TargetResources[0].modifiedProperties
| where tostring(Prop.displayName) == "ConsentAction.Permissions"
| where tostring(Prop.newValue) has_any ("Mail.Read", "Mail.ReadWrite", "Mail.Send")
| project TimeGenerated, UserPrincipalName, AppName, Permissions = tostring(Prop.newValue)
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_oauth_apps`
- **Guidance:** Maintain sanctioned enterprise apps in kv_approved_oauth_apps.

## Analyst Triage Steps
1. Verify app publisher status and review recent mailbox access logs.

## Containment Steps
1. Revoke OAuth grant and disable the enterprise application.
