# [KV-PE-116] Write-Enabled Deploy Key or Webhook Added to Production Repo

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Write-Enabled Deploy Key or Webhook Added to Production Repo. The rule analyzes AzureDevOpsAuditing telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where OperationName has_any ("DeployKey", "ServiceHook", "Webhook", "Repository", "Key") or Area has_any ("Repository", "ServiceHook", "Library")
| where Details has_any ("write", "deploy key", "webhook", "production", "service hook")
| project TimeGenerated, ActorUPN, IpAddress, ProjectName, OperationName, Details
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Write-enabled deploy keys and production webhooks require repository-owner approval and must be scoped to a single repository.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the write-enabled deploy key or webhook added to production repo alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the write-enabled deploy key or webhook added to production repo event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to write-enabled deploy key or webhook added to production repo, then rotate credentials used on the host.
