# [KV-PE-098] High-Privilege User-Assigned Managed Identity Attached to VM

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
High-Privilege User-Assigned Managed Identity Attached to VM. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.COMPUTE/VIRTUALMACHINES/WRITE", "MICROSOFT.COMPUTE/VIRTUALMACHINES/UPDATE/ACTION")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| where tostring(Properties) has_any ("UserAssignedIdentities", "userAssignedIdentities", "ManagedIdentity")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Attaching user-assigned managed identities to VMs must be performed by the platform pipeline with least-privilege identity scope.

## Analyst Triage Steps
1. Compare the high-privilege user-assigned managed identity attached to vm control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to high-privilege user-assigned managed identity attached to vm, then verify logging and alerts remain enabled.
