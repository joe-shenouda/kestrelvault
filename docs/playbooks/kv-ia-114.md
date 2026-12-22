# [KV-IA-114] Azure DevOps Personal Access Token Used From New Geography

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1550.001, T1528, T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure DevOps Personal Access Token Used From New Geography. The rule analyzes AzureDevOpsAuditing telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where isnotempty(IpAddress) and IpAddress !in (TrustedIPs)
| where AuthenticationMechanism has_any ("PAT", "PersonalAccessToken", "Personal Access Token") or Details has_any ("PersonalAccessToken", "pat")
| summarize Operations = count(), Areas = dcount(Area), Projects = dcount(ProjectName) by ActorUPN, IpAddress
| where Operations >= 5
| project TimeGenerated = now(), ActorUPN, IpAddress, Operations, Areas, Projects
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add approved office, VPN, and build-agent egress addresses to kv_trusted_ips.

## Analyst Triage Steps
1. Compare the azure devops personal access token used from new geography control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azure devops personal access token used from new geography, then verify logging and alerts remain enabled.
