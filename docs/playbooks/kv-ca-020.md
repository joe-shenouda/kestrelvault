# [KV-CA-020] Interactive Sign-In Followed by Token Replay Within 10 Minutes

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Interactive Sign-In Followed by Token Replay Within 10 Minutes. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where isnotempty(OriginalRequestId)
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| summarize IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5), ASNs = dcount(ASN), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by UserPrincipalName, OriginalRequestId
| where IPs >= 2 and (LastSeen - FirstSeen) <= 10m
| extend PrimaryIP = tostring(IPList[0])
| project UserPrincipalName, OriginalRequestId, PrimaryIP, IPs, ASNs, FirstSeen, LastSeen
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching interactive sign-in followed by token replay within 10 minutes and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the interactive sign-in followed by token replay within 10 minutes activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to interactive sign-in followed by token replay within 10 minutes.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with interactive sign-in followed by token replay within 10 minutes, and block confirmed malicious infrastructure.
