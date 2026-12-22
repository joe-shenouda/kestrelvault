# [KV-CA-038] High Ratio of Non-Existent Account Probing From External IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
High Ratio of Non-Existent Account Probing From External IP. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType == "50034"
| where isnotempty(IPAddress) and IPAddress !in (TrustedIPs)
| summarize Failures = count(), TargetAccounts = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5) by IPAddress
| where TargetAccounts >= 10
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), IPAddress, SampleUser, TargetAccounts, Failures
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Exclude verified administrative workflows matching high ratio of non-existent account probing from external ip and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the high ratio of non-existent account probing from external ip activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to high ratio of non-existent account probing from external ip.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with high ratio of non-existent account probing from external ip, and block confirmed malicious infrastructure.
