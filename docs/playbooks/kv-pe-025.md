# [KV-PE-025] External B2B Direct Connect Trust Enabled Without Approval

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1484.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
External B2B Direct Connect Trust Enabled Without Approval. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("cross-tenant", "Cross-tenant", "B2B", "Direct Connect")
| where tostring(TargetResources[0].modifiedProperties) has_any ("b2bDirectConnect", "B2B", "DirectConnect", "inboundTrust")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetName = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, TargetName, OperationName, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** B2B direct connect is disabled by default; approved partner tenants need a signed trust record and review date.

## Analyst Triage Steps
1. Review the external b2b direct connect trust enabled without approval alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate external b2b direct connect trust enabled without approval and determine scope.

## Containment Steps
1. Contain the affected entity associated with external b2b direct connect trust enabled without approval using the least disruptive control and preserve evidence.
2. Remediate the root cause for external b2b direct connect trust enabled without approval, rotate exposed credentials, and document the validation outcome.
