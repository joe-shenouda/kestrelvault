# [KV-IA-015] Multiple Failed Sign-Ins Followed by Success From New IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Multiple Failed Sign-Ins Followed by Success From New IP. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let Failures = SigninLogs
| where TimeGenerated > ago(1h) and ResultType != "0"
| summarize FailCount = count(), LastFail = max(TimeGenerated), FailIPs = make_set(IPAddress, 10) by UserPrincipalName
| where FailCount >= 5;
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| join kind=inner (Failures) on UserPrincipalName
| where TimeGenerated between (LastFail .. (LastFail + 15m)) and IPAddress !in (FailIPs)
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, FailCount, LastFail, Location
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching multiple failed sign-ins followed by success from new ip and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the multiple failed sign-ins followed by success from new ip activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to multiple failed sign-ins followed by success from new ip.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with multiple failed sign-ins followed by success from new ip, and block confirmed malicious infrastructure.
