# [KV-PE-100] Global Admin Elevated Access to Root Management Group

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Global Admin Elevated Access to Root Management Group. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| where OperationNameValue has "ELEVATE"
    or (OperationNameValue has "ROLEASSIGNMENTS/WRITE" and tostring(Properties) has_any ("/providers/Microsoft.Management/managementGroups", "Root Management Group", "Tenant Root"))
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Tenant root management group changes require emergency change approval and a documented reason for elevation.

## Analyst Triage Steps
1. Compare the global admin elevated access to root management group control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to global admin elevated access to root management group, then verify logging and alerts remain enabled.
