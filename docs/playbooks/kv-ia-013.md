# [KV-IA-013] Executive Account Sign-In From Rare ISP Outside Baseline

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Executive Account Sign-In From Rare ISP Outside Baseline. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
let VipUsers = _GetWatchlist('kv_vip_users') | project UserPrincipalName = tolower(tostring(UserPrincipalName));
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend UserPrincipalName = tolower(UserPrincipalName), ASN = tostring(AutonomousSystemNumber)
| where UserPrincipalName in (VipUsers)
| where datetime_part("Hour", TimeGenerated) < 7 or datetime_part("Hour", TimeGenerated) >= 19
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| where RiskEventTypes_V2 has_any ("unfamiliarFeatures", "newCountry") or RiskLevelDuringSignIn in~ ("medium", "high")
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, Location, AppDisplayName, RiskLevelDuringSignIn
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`, `kv_vip_users`
- **Guidance:** Populate kv_vip_users from HR executive rosters and add sanctioned travel ASNs to kv_trusted_asns.

## Analyst Triage Steps
1. Verify with the account owner whether the executive account sign-in from rare isp outside baseline activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to executive account sign-in from rare isp outside baseline.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with executive account sign-in from rare isp outside baseline, and block confirmed malicious infrastructure.
