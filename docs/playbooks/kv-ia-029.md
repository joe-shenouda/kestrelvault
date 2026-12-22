# [KV-IA-029] Microsoft Graph Explorer Sign-In by Non-IT User

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Microsoft Graph Explorer Sign-In by Non-IT User. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where AppDisplayName has "Graph Explorer"
| where RiskLevelDuringSignIn in~ ("medium", "high") or RiskEventTypes_V2 has_any ("unfamiliarFeatures", "newCountry")
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, AppDisplayName, Location, RiskLevelDuringSignIn
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching microsoft graph explorer sign-in by non-it user and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the microsoft graph explorer sign-in by non-it user activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to microsoft graph explorer sign-in by non-it user.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with microsoft graph explorer sign-in by non-it user, and block confirmed malicious infrastructure.
