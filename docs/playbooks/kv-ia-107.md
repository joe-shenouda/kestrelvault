# [KV-IA-107] Kubernetes API Server Accessed by Anonymous Principal

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Kubernetes API Server Accessed by Anonymous Principal. The rule analyzes AKSAudit telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Kubernetes Service
- **Tables:** `AKSAudit`
- **Entity mappings:** Account:FullName -> `Username`, IP:Address -> `PrimarySourceIP`

## Detection Query (KQL)
```kql
AKSAudit
| where TimeGenerated > ago(1h)
| extend Username = tostring(User.username), PrimarySourceIP = tostring(SourceIps[0])
| where Username has_any ("system:anonymous", "system:unauthenticated")
| project TimeGenerated, Verb, RequestUri, Username, PrimarySourceIP, UserAgent, StatusCode = tostring(ResponseStatus.code), Resource = tostring(ObjectRef.resource)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Anonymous API access should remain disabled; document any approved health-probe path in the cluster configuration baseline.

## Analyst Triage Steps
1. Compare the kubernetes api server accessed by anonymous principal control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to kubernetes api server accessed by anonymous principal, then verify logging and alerts remain enabled.
