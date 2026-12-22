# [KV-CA-002] MFA Prompt Fatigue Burst Followed by Approval

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1621, T1003.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Detects multiple MFA rejections or timeouts followed by a successful sign-in for the same user within 30 minutes.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `SuccessIP`

## Detection Query (KQL)
```kql
let MfaFails = SigninLogs
    | where TimeGenerated > ago(1h) and ResultType in ("500121", "50074")
    | summarize FailCount = count(), FirstFail = min(TimeGenerated), LastFail = max(TimeGenerated), FailIPs = make_set(IPAddress, 5) by UserPrincipalName
    | where FailCount >= 5;
let MfaSuccess = SigninLogs
    | where TimeGenerated > ago(1h) and ResultType == "0"
    | project SuccessTime = TimeGenerated, UserPrincipalName, SuccessIP = IPAddress, AppDisplayName;
MfaFails
| join kind=inner (MfaSuccess) on UserPrincipalName
| where SuccessTime between (FirstFail .. (LastFail + 30m))
| project UserPrincipalName, FailCount, FirstFail, SuccessTime, SuccessIP, FailIPs, AppDisplayName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Adjust FailCount threshold if legacy mobile clients generate repeat prompts.

## Analyst Triage Steps
1. Contact the user to confirm whether the final MFA approval was intentional.

## Containment Steps
1. Revoke active refresh tokens and reset the user password immediately.
