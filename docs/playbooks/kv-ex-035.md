# [KV-EX-035] Multiple Corporate Devices Issued Remote Wipe Command

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Multiple Corporate Devices Issued Remote Wipe Command. Analyzes IntuneAuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Sentinel
- **Tables:** `IntuneAuditLogs`
- **Entity mappings:** Account:FullName -> `Actor`

## Detection Query (KQL)
```kql
IntuneAuditLogs
| where TimeGenerated > ago(1h)
| where OperationName has_any ("Wipe", "Retire", "Cleanup", "RemoteLock", "Delete")
| where ResultType =~ "Success"
| extend Actor = tostring(Identity)
| summarize Wipes = count() by Actor
| where Wipes >= 3
| project TimeGenerated = now(), Actor, Wipes
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved device-refresh and offboarding wipes must come from the endpoint management service account and ticket queue.

## Analyst Triage Steps
1. Assess the scope of the multiple corporate devices issued remote wipe command event by identifying affected data, destinations, accounts, and recovery points.
2. Correlate the mapped entities with storage, mail, endpoint, and network telemetry to confirm whether data left the organization or recovery was impaired.

## Containment Steps
1. Contain the source and destination of multiple corporate devices issued remote wipe command, disable compromised accounts, and block external transfer endpoints.
2. Preserve evidence, validate backup and recovery integrity, and escalate to the incident response and data-protection process.
