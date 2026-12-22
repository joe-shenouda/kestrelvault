# [KV-IA-108] External Access to Exposed Kubernetes Dashboard Endpoint

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
External Access to Exposed Kubernetes Dashboard Endpoint. The rule analyzes AKSAudit telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Kubernetes Service
- **Tables:** `AKSAudit`
- **Entity mappings:** Account:FullName -> `Username`, IP:Address -> `PrimarySourceIP`

## Detection Query (KQL)
```kql
AKSAudit
| where TimeGenerated > ago(1h)
| where RequestUri has_any ("kubernetes-dashboard", "/api/v1/namespaces/kube-system/services/https:kubernetes-dashboard", "/api/v1/namespaces/kubernetes-dashboard")
| extend Username = tostring(User.username), PrimarySourceIP = tostring(SourceIps[0])
| project TimeGenerated, Verb, RequestUri, Username, PrimarySourceIP, UserAgent, StatusCode = tostring(ResponseStatus.code)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching external access to exposed kubernetes dashboard endpoint and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the external access to exposed kubernetes dashboard endpoint control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to external access to exposed kubernetes dashboard endpoint, then verify logging and alerts remain enabled.
