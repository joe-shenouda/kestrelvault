# [KV-IA-041] Suspicious Email URL Click Followed by Anomalous Sign-In

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Correlates Safe Links URL clicks with risky or unfamiliar Entra ID sign-ins within 30 minutes.

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365, Microsoft Entra ID
- **Tables:** `SigninLogs`, `UrlClickEvents`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let Clicks = UrlClickEvents
    | where Timestamp > ago(1h) and ActionType in~ ("ClickAllowed", "ClickBlocked")
    | extend UserPrincipalName = tolower(AccountUpn)
    | project ClickTime = Timestamp, UserPrincipalName, ClickedUrl = Url;
let RiskyLogins = SigninLogs
    | where TimeGenerated > ago(1h) and ResultType == "0"
    | where RiskLevelDuringSignIn in~ ("medium", "high")
    | extend UserPrincipalName = tolower(UserPrincipalName)
    | project LoginTime = TimeGenerated, UserPrincipalName, IPAddress, RiskLevelDuringSignIn;
Clicks
| join kind=inner (RiskyLogins) on UserPrincipalName
| where LoginTime between (ClickTime .. (ClickTime + 30m))
| project ClickTime, LoginTime, UserPrincipalName, ClickedUrl, IPAddress, RiskLevelDuringSignIn
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude internal phishing simulation domains.

## Analyst Triage Steps
1. Inspect ClickedUrl reputation and review sign-in device attributes.

## Containment Steps
1. Revoke active tokens and purge the lure message tenant-wide.
