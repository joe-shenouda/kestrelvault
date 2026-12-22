# [KV-CA-008] Active Session Shifted Across Incompatible Browsers

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Active Session Shifted Across Incompatible Browsers. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend Browser = tostring(DeviceDetail.browser)
| where isnotempty(SessionId) and isnotempty(Browser)
| summarize Browsers = dcount(Browser), BrowserList = make_set(Browser, 5), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by UserPrincipalName, SessionId
| where Browsers >= 2 and IPs >= 2
| extend PrimaryIP = tostring(IPList[0])
| project UserPrincipalName, SessionId, Browsers, BrowserList, IPs, PrimaryIP
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching active session shifted across incompatible browsers and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the active session shifted across incompatible browsers alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the active session shifted across incompatible browsers event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to active session shifted across incompatible browsers, then rotate credentials used on the host.
