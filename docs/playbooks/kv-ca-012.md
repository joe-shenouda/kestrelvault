# [KV-CA-012] Authentication Downgraded From FIDO2 to SMS Factor

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1556.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Authentication Downgraded From FIDO2 to SMS Factor. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where AuthenticationDetails has_any ("SMS", "Text message", "OneWaySMS") or AuthenticationMethodsUsed has_any ("SMS", "Text message")
| where RiskLevelDuringSignIn in~ ("medium", "high")
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| project TimeGenerated, UserPrincipalName, IPAddress, ASN, AppDisplayName, AuthenticationMethodsUsed, AuthenticationDetails, RiskLevelDuringSignIn
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`
- **Guidance:** Exclude verified administrative workflows matching authentication downgraded from fido2 to sms factor and record every approved exception in change control.

## Analyst Triage Steps
1. Review the authentication downgraded from fido2 to sms factor alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate authentication downgraded from fido2 to sms factor and determine scope.

## Containment Steps
1. Contain the affected entity associated with authentication downgraded from fido2 to sms factor using the least disruptive control and preserve evidence.
2. Remediate the root cause for authentication downgraded from fido2 to sms factor, rotate exposed credentials, and document the validation outcome.
