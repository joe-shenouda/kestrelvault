# [KV-IA-013] Executive Account Sign-In From Rare ISP Outside Baseline

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Executive Account Sign-In From Rare ISP Outside Baseline using SigninLogs (MITRE ATT&CK T1078.004), correlating Account (UserPrincipalName); IP (IPAddress).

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
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
