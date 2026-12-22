# [KV-DE-027] Entra ID Conditional Access Policy Disabled or Deleted

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Entra ID Conditional Access Policy Disabled or Deleted. Analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Delete conditional access policy", "Update conditional access policy", "Disable conditional access policy")
| where OperationName has "Delete" or tostring(TargetResources[0].modifiedProperties) has_any ("\"enabled\":false", "Disabled", "disabled", "state")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), PolicyName = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, PolicyName, OperationName, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Conditional Access policy changes must be made by approved identity administrators and linked to a change ticket.

## Analyst Triage Steps
1. Compare the entra id conditional access policy disabled or deleted control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to entra id conditional access policy disabled or deleted, then verify logging and alerts remain enabled.
