# [KV-IA-016] Device OS Mismatch Against User-Agent String at Login

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Device OS Mismatch Against User-Agent String at Login. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend OS = tostring(DeviceDetail.operatingSystem), UA = tostring(UserAgent)
| where (OS has "Windows" and UA has_any ("Macintosh", "Linux", "Android", "iPhone", "iPad"))
    or (OS has_any ("Mac", "iOS") and UA has "Windows")
    or (OS has "Linux" and UA has "Windows")
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, OS, UA, AutonomousSystemNumber
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching device os mismatch against user-agent string at login and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the device os mismatch against user-agent string at login activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to device os mismatch against user-agent string at login.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with device os mismatch against user-agent string at login, and block confirmed malicious infrastructure.
