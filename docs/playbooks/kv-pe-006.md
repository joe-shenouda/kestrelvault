# [KV-PE-006] Trusted Named Location Expanded With External IP Range

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Trusted Named Location Expanded With External IP Range. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("named location", "Named location", "ipRanges", "trusted location")
| where tostring(TargetResources[0].modifiedProperties) has_any ("ipRanges", "0.0.0.0", "trusted", "Trusted")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), LocationName = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, ActorIP, LocationName, OperationName, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Every trusted named location change must reference an approved network change and named business owner.

## Analyst Triage Steps
1. Review the trusted named location expanded with external ip range alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate trusted named location expanded with external ip range and determine scope.

## Containment Steps
1. Contain the affected entity associated with trusted named location expanded with external ip range using the least disruptive control and preserve evidence.
2. Remediate the root cause for trusted named location expanded with external ip range, rotate exposed credentials, and document the validation outcome.
