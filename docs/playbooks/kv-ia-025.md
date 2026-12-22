# [KV-IA-025] Resource Owner Password Credentials Flow Authentication

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Resource Owner Password Credentials Flow Authentication. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where AuthenticationProtocol in~ ("roPC", "ropc")
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, AppDisplayName, ClientAppUsed, UserAgent
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Retire ROPC rather than allow-list it; document short-lived migration exceptions with an expiry date.

## Analyst Triage Steps
1. Verify with the account owner whether the resource owner password credentials flow authentication activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to resource owner password credentials flow authentication.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with resource owner password credentials flow authentication, and block confirmed malicious infrastructure.
