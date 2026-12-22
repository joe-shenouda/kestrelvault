# [KV-LM-032] SQL Server xp_cmdshell Enabled for Remote Execution

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
SQL Server xp_cmdshell Enabled for Remote Execution. Analyzes SQLSecurityAuditEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure SQL
- **Tables:** `SQLSecurityAuditEvents`
- **Entity mappings:** Account:FullName -> `ServerPrincipalName`, IP:Address -> `ClientIp`

## Detection Query (KQL)
```kql
SQLSecurityAuditEvents
| where TimeGenerated > ago(1h)
| where Statement has_any ("xp_cmdshell", "sp_configure") or ActionName has_any ("XP_CMDSHELL", "SP_CONFIGURE")
| project TimeGenerated, ClientIp, ServerPrincipalName, DatabaseName, ActionName, Statement, Succeeded
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** DBA change windows that enable xp_cmdshell temporarily must be ticketed and reverted after the maintenance task.

## Analyst Triage Steps
1. Compare the sql server xp_cmdshell enabled for remote execution control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to sql server xp_cmdshell enabled for remote execution, then verify logging and alerts remain enabled.
