# [KV-PE-106] Kubernetes Admission Webhook Registered Pointing Externally

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Kubernetes Admission Webhook Registered Pointing Externally. The rule analyzes AKSAudit telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Kubernetes Service
- **Tables:** `AKSAudit`
- **Entity mappings:** Account:FullName -> `Username`, IP:Address -> `PrimarySourceIP`

## Detection Query (KQL)
```kql
AKSAudit
| where TimeGenerated > ago(1h)
| where Verb in~ ("create", "update", "patch") and RequestUri has "mutatingwebhookconfigurations"
| where tostring(RequestObject) has_any ("url", "https://", "http://", "clientConfig", "service")
| extend Username = tostring(User.username), PrimarySourceIP = tostring(SourceIps[0])
| project TimeGenerated, Username, PrimarySourceIP, Verb, RequestUri, RequestObject = tostring(RequestObject), StatusCode = tostring(ResponseStatus.code)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Admission webhooks must be signed by the platform team and point to approved in-cluster services rather than external URLs.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the kubernetes admission webhook registered pointing externally alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the kubernetes admission webhook registered pointing externally event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to kubernetes admission webhook registered pointing externally, then rotate credentials used on the host.
