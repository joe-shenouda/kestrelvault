# [KV-LM-033] Anomalous Cross-Server Query via SQL Linked Server

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Anomalous Cross-Server Query via SQL Linked Server. Analyzes SQLSecurityAuditEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure SQL
- **Tables:** `SQLSecurityAuditEvents`
- **Entity mappings:** Account:FullName -> `ServerPrincipalName`, IP:Address -> `ClientIp`

## Detection Query (KQL)
```kql
SQLSecurityAuditEvents
| where TimeGenerated > ago(1h)
| where Statement has_any ("OPENQUERY", "OPENROWSET", "sp_addlinkedserver", "sp_linkedservers", "linked_server", "linked server") or ActionName has "LINKED"
| summarize Queries = count(), Databases = dcount(DatabaseName), Statements = make_set(Statement, 3) by ClientIp, ServerPrincipalName
| project TimeGenerated = now(), ClientIp, ServerPrincipalName, Queries, Databases, Statements
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved ETL and reporting service accounts with registered linked servers need a scoped exception.

## Analyst Triage Steps
1. Compare the anomalous cross-server query via sql linked server control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to anomalous cross-server query via sql linked server, then verify logging and alerts remain enabled.
