# [KV-IA-115] Self-Hosted CI Runner Triggered by External Fork Pull Request

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1195.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Self-Hosted CI Runner Triggered by External Fork Pull Request. The rule analyzes AzureDevOpsAuditing telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where OperationName has_any ("Pipeline", "Build", "Run")
| where Details has_any ("pullRequest", "pull request", "fork", "external")
| project TimeGenerated, ActorUPN, IpAddress, ProjectName, OperationName, Details
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow external fork validation only on public repositories without self-hosted runners or production service connections.

## Analyst Triage Steps
1. Review the self-hosted ci runner triggered by external fork pull request alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate self-hosted ci runner triggered by external fork pull request and determine scope.

## Containment Steps
1. Contain the affected entity associated with self-hosted ci runner triggered by external fork pull request using the least disruptive control and preserve evidence.
2. Remediate the root cause for self-hosted ci runner triggered by external fork pull request, rotate exposed credentials, and document the validation outcome.
