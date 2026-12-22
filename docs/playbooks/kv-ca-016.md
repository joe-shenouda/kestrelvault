# [KV-CA-016] Off-Hours MFA Push Notification Burst Against Single User

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1621
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Off-Hours MFA Push Notification Burst Against Single User. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType in ("500121", "50074")
| where datetime_part("Hour", TimeGenerated) < 7 or datetime_part("Hour", TimeGenerated) >= 19
| summarize Denials = count(), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5), Apps = dcount(AppDisplayName) by UserPrincipalName
| where Denials >= 5
| extend PrimaryIP = tostring(IPList[0])
| project TimeGenerated = now(), UserPrincipalName, PrimaryIP, Denials, IPs, Apps
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Adjust the after-hours window for legitimate shift workers and on-call accounts approved by HR.

## Analyst Triage Steps
1. Verify with the account owner whether the off-hours mfa push notification burst against single user activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to off-hours mfa push notification burst against single user.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with off-hours mfa push notification burst against single user, and block confirmed malicious infrastructure.
