# [KV-IA-031] Cross-App Token Pivot Across First-Party Client Family

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess, CredentialAccess
- **Techniques:** T1528, T1550.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Detects a single session identifier pivoting across multiple Microsoft first-party client apps from an untrusted ASN.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
let FociApps = dynamic(["Microsoft Office", "Microsoft Teams", "Azure CLI", "Microsoft Azure PowerShell", "Microsoft Exchange REST API Based Reporting"]);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0" and isnotempty(OriginalRequestId)
| extend ASN = tostring(AutonomousSystemNumber)
| where ASN !in (TrustedASNs) and AppDisplayName in~ (FociApps)
| summarize DistinctApps = dcount(AppDisplayName), Apps = make_set(AppDisplayName, 5), IPs = make_set(IPAddress, 5) by UserPrincipalName, OriginalRequestId
| where DistinctApps >= 3
| extend PrimaryIP = tostring(IPs[0])
| project UserPrincipalName, OriginalRequestId, DistinctApps, Apps, PrimaryIP
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Populate corporate VPN and SASE egress ASNs in kv_trusted_asns.

## Analyst Triage Steps
1. Review the sequence of AppDisplayName values and compare UserAgent strings across the session.

## Containment Steps
1. Revoke refresh tokens and enforce Conditional Access device compliance.
