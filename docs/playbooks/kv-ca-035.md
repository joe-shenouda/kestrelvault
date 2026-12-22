# [KV-CA-035] Federated Identity Extranet Lockout Spray Pattern

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Federated Identity Extranet Lockout Spray Pattern. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| where isnotempty(TokenIssuerType) and TokenIssuerType !in~ ("AzureAD", "MicrosoftAccount")
| summarize Failures = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5) by IPAddress, TokenIssuerType
| where Targets >= 8
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), IPAddress, TokenIssuerType, SampleUser, Targets, Failures
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching federated identity extranet lockout spray pattern and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the federated identity extranet lockout spray pattern activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to federated identity extranet lockout spray pattern.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with federated identity extranet lockout spray pattern, and block confirmed malicious infrastructure.
