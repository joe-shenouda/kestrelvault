# [KV-LM-033] Anomalous Cross-Server Query via SQL Linked Server

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for Anomalous Cross-Server Query via SQL Linked Server using SQLSecurityAuditEvents (MITRE ATT&CK T1021), correlating Account (ServerPrincipalName); IP (ClientIp).

## Required Telemetry
- **Connectors:** Azure SQL
- **Tables:** `SQLSecurityAuditEvents`
- **Entity mappings:** Account:FullName -> `ServerPrincipalName`, IP:Address -> `ClientIp`

## Detection Query (KQL)
```kql
SQLSecurityAuditEvents
| where TimeGenerated > ago(1h)
| where Statement has_any ("OPENQUERY", "OPENROWSET", "sp_addlinkedserver", "sp_linkedservers", "linked_server", "linked server") or ActionName has "LINKED"
| summarize TimeGenerated = max(TimeGenerated), Queries = count(), Databases = dcount(DatabaseName), Statements = make_set(Statement, 3) by ClientIp, ServerPrincipalName
| project TimeGenerated, ClientIp, ServerPrincipalName, Queries, Databases, Statements
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved ETL and reporting service accounts with registered linked servers need a scoped exception.

## Analyst Triage Steps
1. Inspect the triggering SQLSecurityAuditEvents record(s) and pivot on ServerPrincipalName, ClientIp to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting SQLSecurityAuditEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
