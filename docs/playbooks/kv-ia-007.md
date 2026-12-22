# [KV-IA-007] Tier-0 Account Sign-In From Unmanaged Endpoint

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Tier-0 Account Sign-In From Unmanaged Endpoint. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where AppDisplayName has_any ("Azure Portal", "Microsoft 365 Admin Center", "Microsoft Azure Management", "Exchange Online", "SharePoint Online")
| where DeviceDetail.isManaged == false or DeviceDetail.isCompliant == false
| extend ASN = tostring(AutonomousSystemNumber), IsManaged = tostring(DeviceDetail.isManaged), IsCompliant = tostring(DeviceDetail.isCompliant)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, AppDisplayName, IsManaged, IsCompliant
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching tier-0 account sign-in from unmanaged endpoint and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the tier-0 account sign-in from unmanaged endpoint activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to tier-0 account sign-in from unmanaged endpoint.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with tier-0 account sign-in from unmanaged endpoint, and block confirmed malicious infrastructure.
