# [KV-PE-021] Recovery Phone or Email Changed Immediately After Risky Login

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Recovery Phone or Email Changed Immediately After Risky Login. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the delivered message or click tied to recovery phone or email changed immediately after risky login for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the recovery phone or email changed immediately after risky login lure.
