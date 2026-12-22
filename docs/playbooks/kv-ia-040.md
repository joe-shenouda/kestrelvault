# [KV-IA-040] Unfamiliar Sign-In Immediately Preceding App Registration

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unfamiliar Sign-In Immediately Preceding App Registration. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AuditLogs`, `SigninLogs`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `ActorIP`

## Detection Query (KQL)
```kql
let RiskySignIns = SigninLogs
| where TimeGenerated > ago(2h) and ResultType == "0"
| where RiskEventTypes_V2 has_any ("unfamiliarFeatures", "newCountry") or RiskLevelDuringSignIn in~ ("high")
| project SignInTime = TimeGenerated, UserPrincipalName, SignInIP = IPAddress;
AuditLogs
| where TimeGenerated > ago(1h) and Result == "success"
| where OperationName has_any ("Add application", "Add service principal", "Register application")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), AppName = tostring(TargetResources[0].displayName)
| join kind=inner (RiskySignIns) on $left.Actor == $right.UserPrincipalName
| where TimeGenerated between (SignInTime .. (SignInTime + 1h))
| project TimeGenerated, Actor, ActorIP, AppName, OperationName, SignInTime, SignInIP
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unfamiliar sign-in immediately preceding app registration and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the unfamiliar sign-in immediately preceding app registration activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to unfamiliar sign-in immediately preceding app registration.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with unfamiliar sign-in immediately preceding app registration, and block confirmed malicious infrastructure.
