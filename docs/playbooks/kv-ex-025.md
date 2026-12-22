# [KV-EX-025] Single Account Cloning Unusual Number of Git Repositories

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1213.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Single Account Cloning Unusual Number of Git Repositories. Analyzes AzureDevOpsAuditing telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where OperationName has_any ("Clone", "Git", "Repository") or Details has_any ("clone", "Clone", "fetch")
| summarize Clones = count(), Projects = dcount(ProjectName), Operations = dcount(OperationName) by ActorUPN, IpAddress
| where Clones >= 15
| project TimeGenerated = now(), ActorUPN, IpAddress, Clones, Projects, Operations
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved migration accounts and build mirrors should be allow-listed by account and agent IP.

## Analyst Triage Steps
1. Verify with the account owner whether the single account cloning unusual number of git repositories activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to single account cloning unusual number of git repositories.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with single account cloning unusual number of git repositories, and block confirmed malicious infrastructure.
