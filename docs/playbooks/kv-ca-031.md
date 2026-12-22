# [KV-CA-031] Password Spray Targeting Legacy Mail Protocols

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Password Spray Targeting Legacy Mail Protocols. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| where ClientAppUsed in~ ("IMAP4", "POP3", "Authenticated SMTP", "SMTP")
| summarize Failures = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5) by IPAddress
| where Targets >= 8 and Failures >= 15
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), IPAddress, SampleUser, Targets, Failures
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching password spray targeting legacy mail protocols and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the password spray targeting legacy mail protocols activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to password spray targeting legacy mail protocols.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with password spray targeting legacy mail protocols, and block confirmed malicious infrastructure.
