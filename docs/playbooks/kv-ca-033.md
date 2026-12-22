# [KV-CA-033] Sustained Brute-Force Attempts Against Tier-0 Accounts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Sustained Brute-Force Attempts Against Tier-0 Accounts. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| where AppDisplayName has_any ("Azure Portal", "Microsoft 365 Admin Center", "Microsoft Azure Management", "Exchange Online", "SharePoint Online")
| summarize Failures = count(), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by UserPrincipalName
| where Failures >= 10
| extend PrimaryIP = tostring(IPList[0])
| project TimeGenerated = now(), UserPrincipalName, PrimaryIP, Failures, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching sustained brute-force attempts against tier-0 accounts and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the sustained brute-force attempts against tier-0 accounts activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to sustained brute-force attempts against tier-0 accounts.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with sustained brute-force attempts against tier-0 accounts, and block confirmed malicious infrastructure.
