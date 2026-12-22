# [KV-PE-105] Privileged Kubernetes DaemonSet Deployed Outside Approved Repo

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1610
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Privileged Kubernetes DaemonSet Deployed Outside Approved Repo using AKSAudit (MITRE ATT&CK T1610), correlating Account (Username); IP (PrimarySourceIP).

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
1. Inspect the triggering AKSAudit record(s) and pivot on Username, PrimarySourceIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AKSAudit evidence for incident response, and add vetted exclusions only after owner sign-off.
