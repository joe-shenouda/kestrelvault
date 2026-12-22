# [KV-PE-115] Unapproved Self-Hosted Build Agent Registered in Pool

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1195.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unapproved Self-Hosted Build Agent Registered in Pool. The rule analyzes AzureDevOpsAuditing telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where OperationName has_any ("Agent", "Pool") or Area has_any ("Agent", "Pool")
| where Details has_any ("agent", "pool", "self-hosted", "added")
| project TimeGenerated, ActorUPN, IpAddress, ProjectName, OperationName, Details
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Self-hosted build agents must be registered by the platform team and run in an isolated, ephemeral network segment.

## Analyst Triage Steps
1. Review the unapproved self-hosted build agent registered in pool alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate unapproved self-hosted build agent registered in pool and determine scope.

## Containment Steps
1. Contain the affected entity associated with unapproved self-hosted build agent registered in pool using the least disruptive control and preserve evidence.
2. Remediate the root cause for unapproved self-hosted build agent registered in pool, rotate exposed credentials, and document the validation outcome.
