# [KV-IA-028] First-Time External Enterprise App Sign-In Across Multiple Users

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
First-Time External Enterprise App Sign-In Across Multiple Users. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** CloudApplication:AppId -> `AppDisplayName`, Account:FullName -> `SampleUser`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where AppOwnerTenantId != AADTenantId
| summarize Users = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by AppDisplayName
| where Users >= 3
| extend SampleUser = tostring(UserList[0]), PrimaryIP = tostring(IPList[0])
| project TimeGenerated = now(), AppDisplayName, SampleUser, PrimaryIP, Users, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Register tenant-approved external SaaS applications in a governance inventory before tuning this rule.

## Analyst Triage Steps
1. Verify with the account owner whether the first-time external enterprise app sign-in across multiple users activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to first-time external enterprise app sign-in across multiple users.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with first-time external enterprise app sign-in across multiple users, and block confirmed malicious infrastructure.
