# [KV-PE-024] Custom Directory Role Created With Credential Write Rights

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Custom Directory Role Created With Credential Write Rights. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("Create role", "Add role", "Create custom role", "Add custom directory role")
| where tostring(TargetResources[0].modifiedProperties) has_any ("Application.ReadWrite.All", "Directory.ReadWrite.All", "Credential", "microsoft.directory/applications/credentials", "RoleManagement")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), RoleName = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, RoleName, OperationName, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Custom directory roles require governance approval and must follow least privilege with a defined permission inventory.

## Analyst Triage Steps
1. Validate the custom directory role created with credential write rights directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
