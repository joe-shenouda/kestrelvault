# [KV-CA-108] CI/CD Pipeline Modified to Export Secret Variable Groups

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
CI/CD Pipeline Modified to Export Secret Variable Groups. The rule analyzes AzureDevOpsAuditing telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where Area =~ "Library" or OperationName has_any ("Library", "VariableGroup")
| where Details has_any ("secret", "variable", "export", "pipeline") or OperationName has_any ("Library", "VariableGroup")
| project TimeGenerated, ActorUPN, IpAddress, ProjectName, Area, OperationName, Details
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** CI/CD templates that legitimately read variable groups from pipelines require an approved service connection and project allow-list.

## Analyst Triage Steps
1. Review the ci/cd pipeline modified to export secret variable groups network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for ci/cd pipeline modified to export secret variable groups.
