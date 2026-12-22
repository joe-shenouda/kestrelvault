# [KV-PE-014] Cross-Tenant Access Policy Modified to Trust External Tenant

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1484.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Cross-Tenant Access Policy Modified to Trust External Tenant. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has "cross-tenant"
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetName = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, TargetName, OperationName, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Cross-tenant trust changes must reference a partner onboarding record and explicitly document allowed and blocked tenants.

## Analyst Triage Steps
1. Compare the cross-tenant access policy modified to trust external tenant control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to cross-tenant access policy modified to trust external tenant, then verify logging and alerts remain enabled.
