# [KV-CA-021] Admin Refresh Token Pivoted Across Multiple Cloud Clients

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Admin Refresh Token Pivoted Across Multiple Cloud Clients. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where isnotempty(SessionId)
| where AppDisplayName has_any ("Azure Portal", "Microsoft 365 Admin Center", "Microsoft Azure Management", "Exchange Online", "SharePoint Online", "Microsoft Graph")
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| summarize Apps = dcount(AppDisplayName), AppList = make_set(AppDisplayName, 5), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by UserPrincipalName, SessionId
| where Apps >= 3
| extend PrimaryIP = tostring(IPList[0])
| project UserPrincipalName, SessionId, PrimaryIP, Apps, AppList, IPs
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching admin refresh token pivoted across multiple cloud clients and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the admin refresh token pivoted across multiple cloud clients activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to admin refresh token pivoted across multiple cloud clients.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with admin refresh token pivoted across multiple cloud clients, and block confirmed malicious infrastructure.
