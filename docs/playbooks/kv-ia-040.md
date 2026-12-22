# [KV-IA-040] Unfamiliar Sign-In Immediately Preceding App Registration

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Unfamiliar Sign-In Immediately Preceding App Registration using AuditLogs, SigninLogs (MITRE ATT&CK T1078.004), correlating Account (Actor); IP (ActorIP).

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
1. Inspect the triggering AuditLogs, SigninLogs record(s) and pivot on Actor, ActorIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AuditLogs, SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
