# [KV-CA-118] Azure DevOps Service Connection Token Extracted via Pipeline

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure DevOps Service Connection Token Extracted via Pipeline. The rule analyzes AzureDevOpsAuditing telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where OperationName has_any ("ServiceConnection", "Authorization") or Area has_any ("ServiceConnection", "DistributedTask")
| where Details has_any ("token", "secret", "service connection", "authorization", "pipeline")
| summarize Events = count(), Projects = dcount(ProjectName) by ActorUPN, IpAddress
| where Events >= 2
| project TimeGenerated = now(), ActorUPN, IpAddress, Events, Projects
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Only approved release pipelines may access production service connections from documented agent IP ranges.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the azure devops service connection token extracted via pipeline alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the azure devops service connection token extracted via pipeline event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to azure devops service connection token extracted via pipeline, then rotate credentials used on the host.
