# [KV-LM-032] SQL Server xp_cmdshell Enabled for Remote Execution

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for SQL Server xp_cmdshell Enabled for Remote Execution using SQLSecurityAuditEvents (MITRE ATT&CK T1021), correlating Account (ServerPrincipalName); IP (ClientIp).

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
1. Inspect the triggering SQLSecurityAuditEvents record(s) and pivot on ServerPrincipalName, ClientIp to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting SQLSecurityAuditEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
