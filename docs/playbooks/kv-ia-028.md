# [KV-IA-028] First-Time External Enterprise App Sign-In Across Multiple Users

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for First-Time External Enterprise App Sign-In Across Multiple Users using SigninLogs (MITRE ATT&CK T1528, T1078.004), correlating CloudApplication (AppDisplayName); Account (SampleUser); IP (PrimaryIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** CloudApplication:AppId -> `AppDisplayName`, Account:FullName -> `SampleUser`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where AppOwnerTenantId != AADTenantId
| summarize TimeGenerated = max(TimeGenerated), Users = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by AppDisplayName
| where Users >= 3
| extend SampleUser = tostring(UserList[0]), PrimaryIP = tostring(IPList[0])
| project TimeGenerated, AppDisplayName, SampleUser, PrimaryIP, Users, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Register tenant-approved external SaaS applications in a governance inventory before tuning this rule.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on AppDisplayName, SampleUser, PrimaryIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
