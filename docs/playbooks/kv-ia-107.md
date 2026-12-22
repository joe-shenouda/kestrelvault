# [KV-IA-107] Kubernetes API Server Accessed by Anonymous Principal

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Kubernetes API Server Accessed by Anonymous Principal using AKSAudit (MITRE ATT&CK T1190), correlating Account (Username); IP (PrimarySourceIP).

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
1. Inspect the triggering AKSAudit record(s) and pivot on Username, PrimarySourceIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AKSAudit evidence for incident response, and add vetted exclusions only after owner sign-off.
