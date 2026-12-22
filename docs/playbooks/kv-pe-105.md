# [KV-PE-105] Privileged Kubernetes DaemonSet Deployed Outside Approved Repo

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1610
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Privileged Kubernetes DaemonSet Deployed Outside Approved Repo. The rule analyzes AKSAudit telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Kubernetes Service
- **Tables:** `AKSAudit`
- **Entity mappings:** Account:FullName -> `Username`, IP:Address -> `PrimarySourceIP`

## Detection Query (KQL)
```kql
AKSAudit
| where TimeGenerated > ago(1h)
| where Verb in~ ("create", "update", "patch") and RequestUri has "daemonsets"
| where tostring(RequestObject) has_any ("\"privileged\":true", "\"hostPID\":true", "\"hostNetwork\":true", "\"hostPath\"")
| extend Username = tostring(User.username), PrimarySourceIP = tostring(SourceIps[0])
| project TimeGenerated, Username, PrimarySourceIP, Verb, RequestUri, RequestObject = tostring(RequestObject), StatusCode = tostring(ResponseStatus.code)
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Privileged DaemonSets are deployed only from the approved platform repository and reviewed by the cluster security owner.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the privileged kubernetes daemonset deployed outside approved repo alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the privileged kubernetes daemonset deployed outside approved repo event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to privileged kubernetes daemonset deployed outside approved repo, then rotate credentials used on the host.
