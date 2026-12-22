# [KV-IA-115] Self-Hosted CI Runner Triggered by External Fork Pull Request

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1195.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Self-Hosted CI Runner Triggered by External Fork Pull Request using AzureDevOpsAuditing (MITRE ATT&CK T1195.002), correlating Account (ActorUPN); IP (IpAddress).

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
1. Inspect the triggering AzureDevOpsAuditing record(s) and pivot on ActorUPN, IpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AzureDevOpsAuditing evidence for incident response, and add vetted exclusions only after owner sign-off.
