# [KV-IA-020] Simultaneous Sign-Ins From Three or More Geographies

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Simultaneous Sign-Ins From Three or More Geographies. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend Country = tostring(LocationDetails.countryOrRegion), ASN = tostring(AutonomousSystemNumber)
| where isnotempty(Country) and isnotempty(ASN) and ASN !in (TrustedASNs)
| summarize Countries = dcount(Country), CountryList = make_set(Country, 5), IPs = make_set(IPAddress, 5), MinTime = min(TimeGenerated), MaxTime = max(TimeGenerated) by UserPrincipalName
| where Countries >= 3
| extend PrimaryIP = tostring(IPs[0])
| project UserPrincipalName, Countries, CountryList, PrimaryIP, MinTime, MaxTime
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching simultaneous sign-ins from three or more geographies and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the simultaneous sign-ins from three or more geographies activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to simultaneous sign-ins from three or more geographies.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with simultaneous sign-ins from three or more geographies, and block confirmed malicious infrastructure.
