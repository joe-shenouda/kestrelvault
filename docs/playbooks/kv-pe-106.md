# [KV-PE-106] Kubernetes Admission Webhook Registered Pointing Externally

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Kubernetes Admission Webhook Registered Pointing Externally using AKSAudit (MITRE ATT&CK T1098), correlating Account (Username); IP (PrimarySourceIP).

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
1. Inspect the triggering AKSAudit record(s) and pivot on Username, PrimarySourceIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AKSAudit evidence for incident response, and add vetted exclusions only after owner sign-off.
