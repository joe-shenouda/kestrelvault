# [KV-IA-023] Multi-Tenant App Requesting Offline Access and Directory Read

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Multi-Tenant App Requesting Offline Access and Directory Read. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| where tostring(Prop.newValue) has "offline_access"
| where tostring(Prop.newValue) has_any ("Directory.Read.All", "User.Read.All", "Application.Read.All")
| project TimeGenerated, UserPrincipalName, AppName, Permissions = tostring(Prop.newValue)
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_oauth_apps`
- **Guidance:** Register approved multi-tenant automation applications in kv_approved_oauth_apps with owner attestation.

## Analyst Triage Steps
1. Validate the multi-tenant app requesting offline access and directory read directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
