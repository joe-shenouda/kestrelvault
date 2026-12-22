# [KV-PE-023] Hardware Security Key Registered From Rare Geography

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Hardware Security Key Registered From Rare Geography. The rule analyzes AuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
AuditLogs
| where TimeGenerated > ago(1h) and Result =~ "success"
| where OperationName has_any ("User registered security info", "User registered all security info", "Admin registered security info")
| where tostring(TargetResources[0].modifiedProperties) has_any ("FIDO2", "Security Key", "Passkey", "webauthn", "Windows Hello")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetUser = tostring(TargetResources[0].userPrincipalName)
| where isnotempty(ActorIP) and ActorIP !in (TrustedIPs)
| project TimeGenerated, Actor, ActorIP, TargetUser, OperationName, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Hardware key enrollment from a new network should be verified with the user and matched to a device issuance record.

## Analyst Triage Steps
1. Review the hardware security key registered from rare geography alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate hardware security key registered from rare geography and determine scope.

## Containment Steps
1. Contain the affected entity associated with hardware security key registered from rare geography using the least disruptive control and preserve evidence.
2. Remediate the root cause for hardware security key registered from rare geography, rotate exposed credentials, and document the validation outcome.
