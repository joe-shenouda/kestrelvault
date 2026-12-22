# [KV-IA-024] Tenant-Wide Spike in Device Code Authentication Attempts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1528, T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Tenant-Wide Spike in Device Code Authentication Attempts using SigninLogs (MITRE ATT&CK T1528, T1078.004), correlating Account (SampleUser).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(30m)
| where AuthenticationProtocol =~ "deviceCode"
| summarize TimeGenerated = max(TimeGenerated), Attempts = count(), Users = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), IPs = dcount(IPAddress) by AppDisplayName
| where Users >= 5
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, AppDisplayName, SampleUser, Attempts, Users, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude scheduled tenant-wide device code tests announced in advance by the identity team.

## Analyst Triage Steps
1. Inspect the triggering SigninLogs record(s) and pivot on SampleUser to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting SigninLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
