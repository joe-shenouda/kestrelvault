# [KV-PE-099] External Azure Lighthouse Managed Services Delegation Created

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1484.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
External Azure Lighthouse Managed Services Delegation Created. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.MANAGEDSERVICES/REGISTRATIONDEFINITIONS/WRITE", "MICROSOFT.MANAGEDSERVICES/REGISTRATIONASSIGNMENTS/WRITE", "MICROSOFT.MANAGEDSERVICES/REGISTRATIONS/WRITE")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Azure Lighthouse delegations require executive approval and a defined external managed-services partner tenant.

## Analyst Triage Steps
1. Compare the external azure lighthouse managed services delegation created change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
