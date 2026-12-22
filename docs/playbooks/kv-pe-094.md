# [KV-PE-094] Unapproved Azure Automation Webhook Attached to Runbook

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unapproved Azure Automation Webhook Attached to Runbook. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.AUTOMATION/AUTOMATIONACCOUNTS/WEBHOOKS/WRITE", "MICROSOFT.AUTOMATION/AUTOMATIONACCOUNTS/WEBHOOKS/ACTION", "MICROSOFT.AUTOMATION/AUTOMATIONACCOUNTS/RUNBOOKS/WEBHOOKS/WRITE")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Automation webhooks are disabled by policy; approved exceptions need expiry dates and caller IP restrictions.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unapproved azure automation webhook attached to runbook alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unapproved azure automation webhook attached to runbook event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unapproved azure automation webhook attached to runbook, then rotate credentials used on the host.
