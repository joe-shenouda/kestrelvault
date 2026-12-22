# [KV-CA-047] Authentication Spray Targeting External Guest Identities

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Authentication Spray Targeting External Guest Identities. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| where UserType =~ "Guest"
| where isnotempty(IPAddress) and IPAddress !in (TrustedIPs)
| summarize Failures = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5) by IPAddress
| where Targets >= 5
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), IPAddress, SampleUser, Targets, Failures
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Exclude verified administrative workflows matching authentication spray targeting external guest identities and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the authentication spray targeting external guest identities activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to authentication spray targeting external guest identities.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with authentication spray targeting external guest identities, and block confirmed malicious infrastructure.
