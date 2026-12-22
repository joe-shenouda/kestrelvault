# [KV-CA-106] Cluster-Wide Kubernetes Secrets Enumeration by Non-System User

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Cluster-Wide Kubernetes Secrets Enumeration by Non-System User using AKSAudit (MITRE ATT&CK T1552.001), correlating Account (Username); IP (PrimarySourceIP).

## Required Telemetry
- **Connectors:** Azure Kubernetes Service
- **Tables:** `AKSAudit`
- **Entity mappings:** Account:FullName -> `Username`, IP:Address -> `PrimarySourceIP`

## Detection Query (KQL)
```kql
AKSAudit
| where TimeGenerated > ago(1h)
| where Verb =~ "list" and RequestUri has "secrets"
| extend Username = tostring(User.username), PrimarySourceIP = tostring(SourceIps[0]), Namespace = tostring(ObjectRef.namespace)
| where not(Username startswith "system:")
| summarize TimeGenerated = max(TimeGenerated), SecretListCalls = count(), DistinctURIs = dcount(RequestUri), Namespaces = dcount(Namespace) by Username, PrimarySourceIP
| where SecretListCalls >= 3
| project TimeGenerated, Username, PrimarySourceIP, SecretListCalls, DistinctURIs, Namespaces
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching cluster-wide kubernetes secrets enumeration by non-system user and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering AKSAudit record(s) and pivot on Username, PrimarySourceIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting AKSAudit evidence for incident response, and add vetted exclusions only after owner sign-off.
