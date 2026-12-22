# [KV-PE-115] Unapproved Self-Hosted Build Agent Registered in Pool

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1195.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Unapproved Self-Hosted Build Agent Registered in Pool using AzureDevOpsAuditing (MITRE ATT&CK T1195.002), correlating Account (ActorUPN); IP (IpAddress).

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
1. Inspect the triggering AzureDevOpsAuditing record(s) and pivot on ActorUPN, IpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AzureDevOpsAuditing evidence for incident response, and add vetted exclusions only after owner sign-off.
