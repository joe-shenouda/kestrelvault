# [KV-LM-029] Privileged Host-Namespace Pod Deployed in AKS Cluster

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1611
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Privileged Host-Namespace Pod Deployed in AKS Cluster. Analyzes AKSAudit telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Kubernetes Service
- **Tables:** `AKSAudit`
- **Entity mappings:** Account:FullName -> `Username`, IP:Address -> `SourceIP`

## Detection Query (KQL)
```kql
AKSAudit
| where TimeGenerated > ago(1h)
| where Verb in~ ("create", "update", "patch") and RequestUri has "pods"
| where tostring(RequestObject) has_any ("\"hostPID\":true", "\"hostNetwork\":true", "\"privileged\":true", "\"hostPath\"")
| extend Username = tostring(User.username), SourceIP = tostring(SourceIps[0])
| project TimeGenerated, Username, SourceIP, Verb, RequestUri, RequestObject = tostring(RequestObject), StatusCode = tostring(ResponseStatus.code)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Privileged pods must be admitted only from the platform GitOps repository and approved security policy exceptions.

## Analyst Triage Steps
1. Compare the privileged host-namespace pod deployed in aks cluster control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to privileged host-namespace pod deployed in aks cluster, then verify logging and alerts remain enabled.
