# [KV-EX-024] Private Organization Repository Changed to Public

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1213.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Private Organization Repository Changed to Public. Analyzes AzureDevOpsAuditing telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where OperationName has_any ("Visibility", "Repository", "Repo", "Public")
| where Details has_any ("visibility", "public", "Public", "changed to public")
| project TimeGenerated, ActorUPN, IpAddress, ProjectName, OperationName, Details
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Repository visibility changes require organization-owner approval and are prohibited for production source without review.

## Analyst Triage Steps
1. Review the private organization repository changed to public alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate private organization repository changed to public and determine scope.

## Containment Steps
1. Contain the affected entity associated with private organization repository changed to public using the least disruptive control and preserve evidence.
2. Remediate the root cause for private organization repository changed to public, rotate exposed credentials, and document the validation outcome.
