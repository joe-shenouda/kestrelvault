# [KV-PE-011] Permanent Active Privileged Role Bypassing PIM Eligibility

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Permanent Active Privileged Role Bypassing PIM Eligibility. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
let SensitiveRoles = dynamic(["Global Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator", "Application Administrator", "Cloud Application Administrator", "User Access Administrator", "Exchange Administrator", "SharePoint Administrator", "Security Administrator", "Conditional Access Administrator"]);
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName in~ ("Add member to role", "Add member to role outside of PIM (permanent)")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetUser = tostring(TargetResources[0].userPrincipalName)
| mv-expand Prop = TargetResources[0].modifiedProperties
| where tostring(Prop.displayName) == "Role.DisplayName"
| extend RoleName = trim('"', tostring(Prop.newValue))
| where RoleName in~ (SensitiveRoles)
| project TimeGenerated, Actor, ActorIP, TargetUser, RoleName, OperationName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Standing privileged access should be replaced with PIM eligibility; documented break-glass accounts are the only exception.

## Analyst Triage Steps
1. Review the permanent active privileged role bypassing pim eligibility alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate permanent active privileged role bypassing pim eligibility and determine scope.

## Containment Steps
1. Contain the affected entity associated with permanent active privileged role bypassing pim eligibility using the least disruptive control and preserve evidence.
2. Remediate the root cause for permanent active privileged role bypassing pim eligibility, rotate exposed credentials, and document the validation outcome.
