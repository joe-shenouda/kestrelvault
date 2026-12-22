# [KV-PE-021] Recovery Phone or Email Changed Immediately After Risky Login

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Recovery Phone or Email Changed Immediately After Risky Login using AuditLogs, SigninLogs (MITRE ATT&CK T1098.005), correlating Account (Actor); IP (ActorIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`, `SigninLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
let RiskySignIns = SigninLogs
| where TimeGenerated > ago(2h) and ResultType == "0"
| where RiskLevelDuringSignIn in~ ("medium", "high") or RiskEventTypes_V2 has_any ("unfamiliarFeatures", "newCountry")
| project SignInTime = TimeGenerated, UserPrincipalName = tolower(UserPrincipalName), SignInIP = IPAddress;
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName has_any ("Update user", "User registered security info", "Admin registered security info")
| where tostring(TargetResources[0].modifiedProperties) has_any ("Phone", "Email", "mobilePhone", "otherMails", "ProxyAddresses")
| extend Actor = tolower(tostring(InitiatedBy.user.userPrincipalName)), ActorIP = tostring(InitiatedBy.user.ipAddress), TargetUser = tolower(tostring(TargetResources[0].userPrincipalName))
| join kind=inner (RiskySignIns) on $left.Actor == $right.UserPrincipalName
| where TimeGenerated between (SignInTime .. (SignInTime + 1h))
| project TimeGenerated, Actor, ActorIP, TargetUser, OperationName, SignInTime, SignInIP, ModifiedProperties = tostring(TargetResources[0].modifiedProperties)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** MFA reset after a verified risky sign-in requires identity-team approval and re-registration from a trusted device.

## Analyst Triage Steps
1. Inspect the triggering AuditLogs, SigninLogs record(s) and pivot on Actor, ActorIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AuditLogs, SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
