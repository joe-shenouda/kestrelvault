# [KV-CA-039] Valid Password Verified by Spraying IP Blocked Only at MFA

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Valid Password Verified by Spraying IP Blocked Only at MFA. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50074", "50076", "500121")
| where isnotempty(IPAddress) and IPAddress !in (TrustedIPs)
| summarize ChallengeCount = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), Apps = dcount(AppDisplayName) by IPAddress
| where Targets >= 6
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), IPAddress, SampleUser, Targets, ChallengeCount, Apps
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add approved penetration-testing and corporate VPN egress addresses to kv_trusted_ips.

## Analyst Triage Steps
1. Verify with the account owner whether the valid password verified by spraying ip blocked only at mfa activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to valid password verified by spraying ip blocked only at mfa.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with valid password verified by spraying ip blocked only at mfa, and block confirmed malicious infrastructure.
