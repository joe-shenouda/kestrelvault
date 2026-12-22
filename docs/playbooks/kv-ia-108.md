# [KV-IA-108] External Access to Exposed Kubernetes Dashboard Endpoint

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for External Access to Exposed Kubernetes Dashboard Endpoint using AKSAudit (MITRE ATT&CK T1190), correlating Account (Username); IP (PrimarySourceIP).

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
1. Inspect the triggering AKSAudit record(s) and pivot on Username, PrimarySourceIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AKSAudit evidence for incident response, and add vetted exclusions only after owner sign-off.
