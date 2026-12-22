# [KV-IA-015] Multiple Failed Sign-Ins Followed by Success From New IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Multiple Failed Sign-Ins Followed by Success From New IP using SigninLogs (MITRE ATT&CK T1110.001), correlating Account (UserPrincipalName); IP (IPAddress).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let Failures = SigninLogs
| where TimeGenerated > ago(1h) and ResultType != "0"
| summarize FailCount = count(), LastFail = max(TimeGenerated), FailIPs = make_set(IPAddress, 10) by UserPrincipalName
| where FailCount >= 5;
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| join kind=inner (Failures) on UserPrincipalName
| where TimeGenerated between (LastFail .. (LastFail + 15m)) and IPAddress !in (FailIPs)
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, FailCount, LastFail, Location
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching multiple failed sign-ins followed by success from new ip and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on UserPrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
