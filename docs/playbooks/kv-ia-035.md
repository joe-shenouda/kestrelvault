# [KV-IA-035] Federated Sign-In With Anomalous Token Issuer Metadata

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Federated Sign-In With Anomalous Token Issuer Metadata. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where TokenIssuerType !in~ ("AzureAD", "MicrosoftAccount")
| where isnotempty(TokenIssuerType)
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, TokenIssuerName, TokenIssuerType, AppDisplayName, Location
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching federated sign-in with anomalous token issuer metadata and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the federated sign-in with anomalous token issuer metadata activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to federated sign-in with anomalous token issuer metadata.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with federated sign-in with anomalous token issuer metadata, and block confirmed malicious infrastructure.
