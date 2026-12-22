# [KV-EX-035] Multiple Corporate Devices Issued Remote Wipe Command

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for Multiple Corporate Devices Issued Remote Wipe Command using IntuneAuditLogs (MITRE ATT&CK T1485), correlating Account (Actor).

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
| summarize TimeGenerated = max(TimeGenerated), Wipes = count() by Actor
| where Wipes >= 3
| project TimeGenerated, Actor, Wipes
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved device-refresh and offboarding wipes must come from the endpoint management service account and ticket queue.

## Analyst Triage Steps
1. Inspect the triggering IntuneAuditLogs record(s) and pivot on Actor to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting IntuneAuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
