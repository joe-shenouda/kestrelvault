# [KV-PE-040] Unauthorized User Assigned Purview eDiscovery Manager Role

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized User Assigned Purview eDiscovery Manager Role. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName has_any ("Add member to role", "Add eligible member to role", "Add eDiscovery")
| where tostring(TargetResources) has_any ("eDiscovery Manager", "eDiscovery Administrator", "eDiscovery")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetUser = tostring(TargetResources[0].userPrincipalName)
| project TimeGenerated, Actor, ActorIP, TargetUser, OperationName, TargetDetails = tostring(TargetResources)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** eDiscovery role assignments require legal or compliance case approval and must be time-bound.

## Analyst Triage Steps
1. Verify with the account owner whether the unauthorized user assigned purview ediscovery manager role activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to unauthorized user assigned purview ediscovery manager role.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with unauthorized user assigned purview ediscovery manager role, and block confirmed malicious infrastructure.
