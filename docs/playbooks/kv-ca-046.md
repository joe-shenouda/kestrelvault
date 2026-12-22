# [KV-CA-046] Anomalous Self-Service Password Reset Verification Failures

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Anomalous Self-Service Password Reset Verification Failures. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != "0"
| where AppDisplayName has_any ("Self-Service Password Reset", "Self-service password reset", "Password Reset")
| summarize Failures = count(), Users = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5), IPs = dcount(IPAddress) by AppDisplayName
| where Failures >= 10
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), AppDisplayName, SampleUser, Failures, Users, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching anomalous self-service password reset verification failures and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the anomalous self-service password reset verification failures alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the anomalous self-service password reset verification failures event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to anomalous self-service password reset verification failures, then rotate credentials used on the host.
