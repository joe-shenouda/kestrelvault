# [KV-CA-007] User Reported MFA Fraud Followed by Token Activity

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1621
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
User Reported MFA Fraud Followed by Token Activity. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where RiskDetail =~ "userReportedSuspiciousActivity"
| where RiskState in~ ("atRisk", "confirmedCompromised") or RiskLevelDuringSignIn in~ ("medium", "high")
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, RiskDetail, RiskState, RiskLevelDuringSignIn, SessionId
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching user reported mfa fraud followed by token activity and record every approved exception in change control.

## Analyst Triage Steps
1. Review the user reported mfa fraud followed by token activity network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for user reported mfa fraud followed by token activity.
