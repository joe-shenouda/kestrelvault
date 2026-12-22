# [KV-CA-044] Repeated Failed Logins Against Privileged SQL Accounts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Repeated Failed Logins Against Privileged SQL Accounts. The rule analyzes SQLSecurityAuditEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure SQL
- **Tables:** `SQLSecurityAuditEvents`
- **Entity mappings:** IP:Address -> `ClientIp`, Account:FullName -> `ServerPrincipalName`

## Detection Query (KQL)
```kql
SQLSecurityAuditEvents
| where TimeGenerated > ago(1h)
| where Succeeded == false and ServerPrincipalName =~ "sa"
| summarize Failures = count(), Databases = dcount(DatabaseName) by ClientIp, ServerPrincipalName
| where Failures >= 5
| project TimeGenerated = now(), ClientIp, ServerPrincipalName, Failures, Databases
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching repeated failed logins against privileged sql accounts and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the repeated failed logins against privileged sql accounts control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to repeated failed logins against privileged sql accounts, then verify logging and alerts remain enabled.
