# [KV-IA-017] Entra ID High-Risk Sign-In Allowed Without Remediation

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Entra ID High-Risk Sign-In Allowed Without Remediation. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where RiskLevelDuringSignIn in~ ("high") or RiskLevelAggregated in~ ("high")
| where ConditionalAccessStatus != "failure"
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, AppDisplayName, RiskLevelDuringSignIn, ConditionalAccessStatus
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching entra id high-risk sign-in allowed without remediation and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the entra id high-risk sign-in allowed without remediation activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to entra id high-risk sign-in allowed without remediation.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with entra id high-risk sign-in allowed without remediation, and block confirmed malicious infrastructure.
