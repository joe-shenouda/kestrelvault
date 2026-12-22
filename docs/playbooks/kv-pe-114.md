# [KV-PE-114] Long-Lived Personal Access Token Created in Azure DevOps

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1550.001, T1528, T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Long-Lived Personal Access Token Created in Azure DevOps. The rule analyzes AzureDevOpsAuditing telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where OperationName has_any ("PersonalAccessToken", "PAT", "SshKey", "SSH key", "Token") or Area has_any ("Token", "Authentication", "SSH")
| where Details has_any ("pat", "token", "expiration", "lifetime", "ssh", "key")
| project TimeGenerated, ActorUPN, IpAddress, ProjectName, OperationName, Details
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Long-lived PATs are prohibited; service accounts must use short-lived tokens or workload identity federation.

## Analyst Triage Steps
1. Compare the long-lived personal access token created in azure devops control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to long-lived personal access token created in azure devops, then verify logging and alerts remain enabled.
