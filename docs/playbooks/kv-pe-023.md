# [KV-PE-023] Hardware Security Key Registered From Rare Geography

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Persistence detection for Hardware Security Key Registered From Rare Geography using AuditLogs (MITRE ATT&CK T1098.005), correlating Account (Actor); IP (ActorIP).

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
1. Inspect the triggering AuditLogs record(s) and pivot on Actor, ActorIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
