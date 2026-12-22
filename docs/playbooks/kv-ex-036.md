# [KV-EX-036] Production Kubernetes Namespace Deleted Unexpectedly

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Exfiltration detection for Production Kubernetes Namespace Deleted Unexpectedly using AKSAudit (MITRE ATT&CK T1485), correlating Account (Username); IP (SourceIP).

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
1. Inspect the triggering AKSAudit record(s) and pivot on Username, SourceIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting AKSAudit evidence for incident response, and add vetted exclusions only after owner sign-off.
