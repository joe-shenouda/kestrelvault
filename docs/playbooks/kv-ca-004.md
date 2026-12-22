# [KV-CA-004] Primary Refresh Token Used From New Geography

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Primary Refresh Token Used From New Geography. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend ASN = tostring(AutonomousSystemNumber), TrustType = tostring(DeviceDetail.trustType)
| where TrustType in~ ("AzureAD", "ServerAD")
| where RiskEventTypes_V2 has_any ("newCountry", "unfamiliarFeatures") or RiskLevelDuringSignIn in~ ("medium", "high")
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, Location, AppDisplayName, TrustType, RiskLevelDuringSignIn
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching primary refresh token used from new geography and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the primary refresh token used from new geography activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to primary refresh token used from new geography.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with primary refresh token used from new geography, and block confirmed malicious infrastructure.
