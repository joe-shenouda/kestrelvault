# [KV-EX-036] Production Kubernetes Namespace Deleted Unexpectedly

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Production Kubernetes Namespace Deleted Unexpectedly. Analyzes AKSAudit telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Kubernetes Service
- **Tables:** `AKSAudit`
- **Entity mappings:** Account:FullName -> `Username`, IP:Address -> `SourceIP`

## Detection Query (KQL)
```kql
AKSAudit
| where TimeGenerated > ago(1h)
| where Verb in~ ("delete", "deletecollection")
| where (tostring(ObjectRef.resource) =~ "namespaces" or RequestUri has "/namespaces/")
| extend Username = tostring(User.username), SourceIP = tostring(SourceIps[0]), Namespace = tostring(ObjectRef.name)
| where Namespace has_any ("prod", "production", "prd", "live")
| project TimeGenerated, Username, SourceIP, Namespace, Verb, RequestUri, StatusCode = tostring(ResponseStatus.code)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Production namespace deletion is prohibited outside an approved incident command and GitOps rollback process.

## Analyst Triage Steps
1. Compare the production kubernetes namespace deleted unexpectedly control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to production kubernetes namespace deleted unexpectedly, then verify logging and alerts remain enabled.
