# [KV-IA-024] Tenant-Wide Spike in Device Code Authentication Attempts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Tenant-Wide Spike in Device Code Authentication Attempts. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(30m)
| where AuthenticationProtocol =~ "deviceCode"
| summarize Attempts = count(), Users = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), IPs = dcount(IPAddress) by AppDisplayName
| where Users >= 5
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), AppDisplayName, SampleUser, Attempts, Users, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude scheduled tenant-wide device code tests announced in advance by the identity team.

## Analyst Triage Steps
1. Verify with the account owner whether the tenant-wide spike in device code authentication attempts activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to tenant-wide spike in device code authentication attempts.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with tenant-wide spike in device code authentication attempts, and block confirmed malicious infrastructure.
