# [KV-CA-028] Password Spray Source Achieving Valid Credential Match

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Password Spray Source Achieving Valid Credential Match. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let Spray = SigninLogs
| where TimeGenerated > ago(2h)
| where ResultType in ("50126", "50053")
| summarize Targets = dcount(UserPrincipalName), Failures = count(), LastFail = max(TimeGenerated) by IPAddress
| where Targets >= 8;
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| join kind=inner (Spray) on IPAddress
| where TimeGenerated between (LastFail .. (LastFail + 30m))
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, Targets, Failures, LastFail
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching password spray source achieving valid credential match and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the password spray source achieving valid credential match activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to password spray source achieving valid credential match.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with password spray source achieving valid credential match, and block confirmed malicious infrastructure.
