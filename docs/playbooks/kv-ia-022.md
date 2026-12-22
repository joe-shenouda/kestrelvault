# [KV-IA-022] Unverified OAuth App Granted SharePoint or OneDrive Access

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Unverified OAuth App Granted SharePoint or OneDrive Access. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| where tostring(Prop.newValue) has_any ("Files.Read", "Files.ReadWrite", "Sites.Read", "Sites.ReadWrite", "Sites.Manage")
| project TimeGenerated, UserPrincipalName, AppName, Permissions = tostring(Prop.newValue)
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_oauth_apps`
- **Guidance:** Maintain sanctioned Microsoft 365 applications in kv_approved_oauth_apps after publisher verification.

## Analyst Triage Steps
1. Compare the unverified oauth app granted sharepoint or onedrive access change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
