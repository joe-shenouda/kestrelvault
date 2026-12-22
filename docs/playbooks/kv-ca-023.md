# [KV-CA-023] Repeated Voice Call MFA Rejections Prior to Success

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1621
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Repeated Voice Call MFA Rejections Prior to Success. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `SuccessIP`

## Detection Query (KQL)
```kql
let MfaFails = SigninLogs
| where TimeGenerated > ago(1h) and ResultType in ("500121", "50074")
| where AuthenticationDetails has_any ("Voice", "Call", "Phone")
| summarize FailCount = count(), FirstFail = min(TimeGenerated), LastFail = max(TimeGenerated) by UserPrincipalName
| where FailCount >= 3;
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| project SuccessTime = TimeGenerated, UserPrincipalName, SuccessIP = IPAddress, AppDisplayName
| join kind=inner (MfaFails) on UserPrincipalName
| where SuccessTime between (FirstFail .. (LastFail + 30m))
| project UserPrincipalName, FailCount, FirstFail, SuccessTime, SuccessIP, AppDisplayName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching repeated voice call mfa rejections prior to success and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the repeated voice call mfa rejections prior to success activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to repeated voice call mfa rejections prior to success.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with repeated voice call mfa rejections prior to success, and block confirmed malicious infrastructure.
