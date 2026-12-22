# [KV-LM-029] Privileged Host-Namespace Pod Deployed in AKS Cluster

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1611
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for Privileged Host-Namespace Pod Deployed in AKS Cluster using AKSAudit (MITRE ATT&CK T1611), correlating Account (Username); IP (SourceIP).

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
1. Inspect the triggering AKSAudit record(s) and pivot on Username, SourceIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting AKSAudit evidence for incident response, and add vetted exclusions only after owner sign-off.
