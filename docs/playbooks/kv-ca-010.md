# [KV-CA-010] High-Volume Non-Interactive Token Refresh Across Apps

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
High-Volume Non-Interactive Token Refresh Across Apps. The rule analyzes AADNonInteractiveUserSignInLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AADNonInteractiveUserSignInLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| summarize Refreshes = count(), Apps = dcount(AppDisplayName), AppList = make_set(AppDisplayName, 5) by UserPrincipalName, IPAddress
| where Refreshes >= 50 and Apps >= 5
| project TimeGenerated = now(), UserPrincipalName, IPAddress, Refreshes, Apps, AppList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Baseline approved long-lived application refresh patterns before raising the Refreshes threshold.

## Analyst Triage Steps
1. Verify with the account owner whether the high-volume non-interactive token refresh across apps activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to high-volume non-interactive token refresh across apps.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with high-volume non-interactive token refresh across apps, and block confirmed malicious infrastructure.
