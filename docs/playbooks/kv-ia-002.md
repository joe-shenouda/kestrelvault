# [KV-IA-002] Impossible Travel Between Successful Interactive Sign-Ins

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1003.002, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Flags interactive sign-ins by the same user from two distinct countries within 45 minutes outside trusted ASNs.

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
| where isnotempty(Country) and ASN !in (TrustedASNs)
| summarize Countries = make_set(Country, 5), IPs = make_set(IPAddress, 5), MinTime = min(TimeGenerated), MaxTime = max(TimeGenerated) by UserPrincipalName
| where array_length(Countries) > 1 and (MaxTime - MinTime) <= 45m
| extend PrimaryIP = tostring(IPs[0])
| project UserPrincipalName, Countries, IPs, PrimaryIP, MinTime, MaxTime
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Add corporate VPN and SASE egress ASNs to kv_trusted_asns.

## Analyst Triage Steps
1. Confirm travel status and compare device compliance across both logins.

## Containment Steps
1. Revoke sessions and enforce password reset.
