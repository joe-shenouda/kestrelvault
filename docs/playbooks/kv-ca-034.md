# [KV-CA-034] Automated Password Spray via ROPC OAuth Endpoint

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003, T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Automated Password Spray via ROPC OAuth Endpoint. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| where AuthenticationProtocol in~ ("roPC", "ropc")
| summarize Failures = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5) by IPAddress
| where Targets >= 8
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), IPAddress, SampleUser, Targets, Failures
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching automated password spray via ropc oauth endpoint and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the automated password spray via ropc oauth endpoint activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to automated password spray via ropc oauth endpoint.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with automated password spray via ropc oauth endpoint, and block confirmed malicious infrastructure.
