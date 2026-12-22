# [KV-PE-104] Kubernetes Cluster Admin Role Binding Created for New Subject

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Alerts when an AKS audit log records a ClusterRoleBinding granting cluster-admin privileges.

## Required Telemetry
- **Connectors:** Azure Kubernetes Service
- **Tables:** `AKSAudit`
- **Entity mappings:** Account:FullName -> `Actor`, IP:Address -> `SourceIP`

## Detection Query (KQL)
```kql
AKSAudit
| where TimeGenerated > ago(1h) and Verb in~ ("create", "update", "patch")
| where ObjectRef.resource =~ "clusterrolebindings"
| where tostring(RequestObject) has "cluster-admin"
| extend Actor = tostring(User.username), SourceIP = tostring(SourceIps[0]), BindingName = tostring(ObjectRef.name)
| where Actor !startswith "system:"
| project TimeGenerated, Actor, SourceIP, BindingName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude GitOps controller service accounts if managed outside system: namespace.

## Analyst Triage Steps
1. Inspect the bound subject in RequestObject and verify cluster change approval.

## Containment Steps
1. Delete the unauthorized ClusterRoleBinding and rotate affected kubeconfig credentials.
