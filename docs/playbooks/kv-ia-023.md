# [KV-IA-023] Multi-Tenant App Requesting Offline Access and Directory Read

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Multi-Tenant App Requesting Offline Access and Directory Read using AuditLogs (MITRE ATT&CK T1528, T1078.004), correlating Account (UserPrincipalName).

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
1. Inspect the triggering AuditLogs record(s) and pivot on UserPrincipalName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
