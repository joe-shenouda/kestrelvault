# [KV-PE-107] Unauthorized Container Registry Build Task or Webhook Added

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1525
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized Container Registry Build Task or Webhook Added. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.CONTAINERREGISTRY/REGISTRIES/TASKS/WRITE", "MICROSOFT.CONTAINERREGISTRY/REGISTRIES/WEBHOOKS/WRITE", "MICROSOFT.CONTAINERREGISTRY/REGISTRIES/TASKS/RUN/ACTION")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** ACR tasks and webhooks must be deployed from the platform pipeline and target approved internal registries and endpoints.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unauthorized container registry build task or webhook added alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unauthorized container registry build task or webhook added event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unauthorized container registry build task or webhook added, then rotate credentials used on the host.
