# [KV-PE-029] Tenant User Consent Policy Weakened to Allow Unverified Apps

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Tenant User Consent Policy Weakened to Allow Unverified Apps. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("consent", "Consent", "authorization policy", "Authorization Policy", "PermissionGrantPolicy")
    or tostring(TargetResources) has_any ("PermissionGrantPolicy", "ConsentPolicy", "DefaultUserRolePermissions")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetName = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, TargetName, OperationName, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** User consent settings may be relaxed only with security leadership approval and after publisher verification controls are enabled.

## Analyst Triage Steps
1. Compare the tenant user consent policy weakened to allow unverified apps control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to tenant user consent policy weakened to allow unverified apps, then verify logging and alerts remain enabled.
