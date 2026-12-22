# [KV-CA-032] Tenant-Wide Surge in Smart Lockout Events

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Tenant-Wide Surge in Smart Lockout Events. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(30m)
| where ResultType == "50053"
| summarize Lockouts = count(), Users = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), IPs = dcount(IPAddress) by Location
| where Users >= 8
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), Location, SampleUser, Lockouts, Users, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching tenant-wide surge in smart lockout events and record every approved exception in change control.

## Analyst Triage Steps
1. Review the tenant-wide surge in smart lockout events alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate tenant-wide surge in smart lockout events and determine scope.

## Containment Steps
1. Contain the affected entity associated with tenant-wide surge in smart lockout events using the least disruptive control and preserve evidence.
2. Remediate the root cause for tenant-wide surge in smart lockout events, rotate exposed credentials, and document the validation outcome.
