# [KV-PE-022] Dynamic Group Membership Rule Altered on Privileged Group

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Dynamic Group Membership Rule Altered on Privileged Group. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Update group", "Update dynamic group", "Set group")
| where tostring(TargetResources[0].modifiedProperties) has_any ("MembershipRule", "membershipRule")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), GroupName = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, GroupName, OperationName, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Dynamic rule edits for privileged groups require group-owner approval and a tested rule preview before saving.

## Analyst Triage Steps
1. Review the dynamic group membership rule altered on privileged group alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate dynamic group membership rule altered on privileged group and determine scope.

## Containment Steps
1. Contain the affected entity associated with dynamic group membership rule altered on privileged group using the least disruptive control and preserve evidence.
2. Remediate the root cause for dynamic group membership rule altered on privileged group, rotate exposed credentials, and document the validation outcome.
