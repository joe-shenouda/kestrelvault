# [KV-CA-041] Repeated SMTP Submission Authentication Failures

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Repeated SMTP Submission Authentication Failures. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| where ClientAppUsed in~ ("Authenticated SMTP", "SMTP")
| where isnotempty(IPAddress) and IPAddress !in (TrustedIPs)
| summarize Failures = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5) by IPAddress
| where Targets >= 6 and Failures >= 10
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), IPAddress, SampleUser, Targets, Failures
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Exclude verified administrative workflows matching repeated smtp submission authentication failures and record every approved exception in change control.

## Analyst Triage Steps
1. Review the repeated smtp submission authentication failures alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate repeated smtp submission authentication failures and determine scope.

## Containment Steps
1. Contain the affected entity associated with repeated smtp submission authentication failures using the least disruptive control and preserve evidence.
2. Remediate the root cause for repeated smtp submission authentication failures, rotate exposed credentials, and document the validation outcome.
