# [KV-CA-106] Cluster-Wide Kubernetes Secrets Enumeration by Non-System User

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Cluster-Wide Kubernetes Secrets Enumeration by Non-System User. The rule analyzes AKSAudit telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize SecretListCalls = count(), DistinctURIs = dcount(RequestUri), Namespaces = dcount(Namespace) by Username, PrimarySourceIP
| where SecretListCalls >= 3
| project TimeGenerated = now(), Username, PrimarySourceIP, SecretListCalls, DistinctURIs, Namespaces
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching cluster-wide kubernetes secrets enumeration by non-system user and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the cluster-wide kubernetes secrets enumeration by non-system user control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to cluster-wide kubernetes secrets enumeration by non-system user, then verify logging and alerts remain enabled.
