# [KV-CA-001] Session Token Replay Across Divergent ASNs

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess, InitialAccess
- **Status:** `production` (`v1.0.0`)

## Description
Flags sessions reusing the same OriginalRequestId across multiple untrusted ASNs within 1 hour.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0" and isnotempty(OriginalRequestId)
| extend ASN = tostring(AutonomousSystemNumber)
| where ASN !in (TrustedASNs)
| summarize DistinctASNs = dcount(ASN), IPs = make_set(IPAddress, 5) by UserPrincipalName, OriginalRequestId
| where DistinctASNs > 1
| extend PrimaryIP = tostring(IPs[0])
| project UserPrincipalName, OriginalRequestId, DistinctASNs, PrimaryIP
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Populate corporate SASE and VPN ASNs in kv_trusted_asns.

## Analyst Triage Steps
1. Inspect ASN ownership and review post-login audit events for the user.

## Containment Steps
1. Revoke sessions and reset credentials immediately.
