# [KV-CA-037] Single Account Attacked Simultaneously From Rotating IPs

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Single Account Attacked Simultaneously From Rotating IPs. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| summarize Failures = count(), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by UserPrincipalName
| where Failures >= 10 and IPs >= 6
| extend PrimaryIP = tostring(IPList[0])
| project TimeGenerated = now(), UserPrincipalName, PrimaryIP, Failures, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching single account attacked simultaneously from rotating ips and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the single account attacked simultaneously from rotating ips activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to single account attacked simultaneously from rotating ips.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with single account attacked simultaneously from rotating ips, and block confirmed malicious infrastructure.
