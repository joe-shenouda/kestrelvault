# [KV-CA-029] High-Velocity Credential Stuffing Across Distinct Applications

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
High-Velocity Credential Stuffing Across Distinct Applications. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| summarize Failures = count(), Targets = dcount(UserPrincipalName), Apps = dcount(AppDisplayName), UserList = make_set(UserPrincipalName, 5) by IPAddress
| where Failures >= 25 and Targets >= 10 and Apps >= 3
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), IPAddress, SampleUser, Failures, Targets, Apps
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching high-velocity credential stuffing across distinct applications and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the high-velocity credential stuffing across distinct applications activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to high-velocity credential stuffing across distinct applications.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with high-velocity credential stuffing across distinct applications, and block confirmed malicious infrastructure.
