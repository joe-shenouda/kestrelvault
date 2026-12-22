# [KV-CA-005] MFA Denied Repeatedly Before Approval From New IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1621
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
MFA Denied Repeatedly Before Approval From New IP. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let Denied = SigninLogs
| where TimeGenerated > ago(2h) and ResultType in ("500121", "50074")
| summarize Denials = count(), FirstDenial = min(TimeGenerated), LastDenial = max(TimeGenerated) by UserPrincipalName, IPAddress
| where Denials >= 3;
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| join kind=inner (Denied) on UserPrincipalName, IPAddress
| where TimeGenerated between (LastDenial .. (LastDenial + 15m))
| project TimeGenerated, UserPrincipalName, IPAddress, Denials, FirstDenial, LastDenial, AppDisplayName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching mfa denied repeatedly before approval from new ip and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the mfa denied repeatedly before approval from new ip activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to mfa denied repeatedly before approval from new ip.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with mfa denied repeatedly before approval from new ip, and block confirmed malicious infrastructure.
