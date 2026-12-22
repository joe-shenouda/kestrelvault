# [KV-LM-028] Interactive Shell Exec Invoked Across Multiple AKS Pods

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1609
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Interactive Shell Exec Invoked Across Multiple AKS Pods. Analyzes AKSAudit telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Kubernetes Service
- **Tables:** `AKSAudit`
- **Entity mappings:** Account:FullName -> `Username`, IP:Address -> `SourceIP`

## Detection Query (KQL)
```kql
AKSAudit
| where TimeGenerated > ago(1h)
| where RequestUri has "/exec"
| extend Username = tostring(User.username), SourceIP = tostring(SourceIps[0])
| summarize Pods = dcount(PodName), PodList = make_set(PodName, 5), Calls = count() by Username, SourceIP
| where Pods >= 3
| project TimeGenerated = now(), Username, SourceIP, Pods, PodList, Calls
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Break-glass debugging sessions by the platform team should be tied to an incident and limited to one pod at a time.

## Analyst Triage Steps
1. Compare the interactive shell exec invoked across multiple aks pods control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to interactive shell exec invoked across multiple aks pods, then verify logging and alerts remain enabled.
