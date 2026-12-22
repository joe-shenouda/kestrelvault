# [KV-LM-044] Certificate Authentication Used on First-Time Server

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Certificate Authentication Used on First-Time Server. Analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where AuthenticationDetails has_any ("Certificate", "X509", "PKINIT", "Client Certificate") or AuthenticationMethodsUsed has "Certificate"
| where RiskLevelDuringSignIn in~ ("medium", "high") or RiskEventTypes_V2 has_any ("unfamiliarFeatures", "newCountry")
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, AuthenticationDetails, RiskLevelDuringSignIn, Location
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Smart-card and certificate-based administrators should be baselined by device and network before tuning.

## Analyst Triage Steps
1. Validate the certificate authentication used on first-time server directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
