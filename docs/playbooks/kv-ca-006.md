# [KV-CA-006] Refresh Token Replay With Divergent OS Fingerprint

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Refresh Token Replay With Divergent OS Fingerprint. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend OS = tostring(DeviceDetail.operatingSystem)
| where isnotempty(OS) and isnotempty(OriginalRequestId)
| summarize OSs = dcount(OS), OSList = make_set(OS, 5), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by UserPrincipalName, OriginalRequestId
| where OSs >= 2 and IPs >= 2
| extend PrimaryIP = tostring(IPList[0])
| project UserPrincipalName, OriginalRequestId, OSs, OSList, IPs, PrimaryIP
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching refresh token replay with divergent os fingerprint and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the refresh token replay with divergent os fingerprint activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to refresh token replay with divergent os fingerprint.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with refresh token replay with divergent os fingerprint, and block confirmed malicious infrastructure.
