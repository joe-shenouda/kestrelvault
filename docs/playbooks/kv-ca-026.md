# [KV-CA-026] Distributed Password Spray Across Multiple Tenant Accounts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Identifies invalid credential spikes targeting numerous accounts from an untrusted ASN within 1 hour.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType in ("50126", "50053")
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| summarize TargetUsers = dcount(UserPrincipalName), DistinctIPs = dcount(IPAddress), SampleIPs = make_set(IPAddress, 5), FailCount = count() by ASN
| where TargetUsers >= 15 and FailCount >= 25
| extend PrimaryIP = tostring(SampleIPs[0])
| project ASN, TargetUsers, DistinctIPs, FailCount, PrimaryIP, SampleIPs
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Add corporate egress ASNs and authorized penetration test ranges to kv_trusted_asns.

## Analyst Triage Steps
1. Cross-check SampleIPs for any successful logins or MFA-blocked attempts during the window.

## Containment Steps
1. Block offending IPs or ASN in Conditional Access named locations.
