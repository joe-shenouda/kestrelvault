# [KV-CA-049] Coordinated Spray Across Both On-Premises AD and Entra ID

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Coordinated Spray Across Both On-Premises AD and Entra ID. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID, Windows Security Events via AMA
- **Tables:** `SecurityEvent`, `SigninLogs`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `SampleIP`

## Detection Query (KQL)
```kql
let CloudFails = SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| summarize CloudFails = count(), CloudAccounts = dcount(UserPrincipalName), CloudIPs = dcount(IPAddress) by UserPrincipalName
| where CloudFails >= 10;
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4625
| summarize OnPremFails = count(), Hosts = dcount(Computer), SampleIP = any(IpAddress) by TargetUserName
| where OnPremFails >= 10
| join kind=inner (CloudFails) on $left.TargetUserName == $right.UserPrincipalName
| project TimeGenerated = now(), TargetUserName, OnPremFails, CloudFails, CloudAccounts, CloudIPs, Hosts, SampleIP
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Service accounts with documented dual-environment probes need an explicit exception approved by both platform owners.

## Analyst Triage Steps
1. Verify with the account owner whether the coordinated spray across both on-premises ad and entra id activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to coordinated spray across both on-premises ad and entra id.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with coordinated spray across both on-premises ad and entra id, and block confirmed malicious infrastructure.
