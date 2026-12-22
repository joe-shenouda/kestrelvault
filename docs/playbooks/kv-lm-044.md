# [KV-LM-044] Certificate Authentication Used on First-Time Server

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for Certificate Authentication Used on First-Time Server using SigninLogs (MITRE ATT&CK T1021), correlating Account (UserPrincipalName); IP (IPAddress).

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
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
