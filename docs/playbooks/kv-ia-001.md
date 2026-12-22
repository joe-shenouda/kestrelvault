# [KV-IA-001] Device Code Authentication From Untrusted Network

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Detects successful device code sign-ins originating outside trusted corporate ASNs.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where AuthenticationProtocol =~ "deviceCode"
| extend ASN = tostring(AutonomousSystemNumber)
| where ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, AppDisplayName
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Add approved corporate egress ASNs and kiosk accounts to watchlists.

## Analyst Triage Steps
1. Confirm with the user whether device code sign-in was initiated intentionally.

## Containment Steps
1. Revoke active refresh tokens and enforce Conditional Access block on device code flow.
