# [KV-IA-034] Managed Identity Sign-In Originating Outside Azure Ranges

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Managed Identity Sign-In Originating Outside Azure Ranges. The rule analyzes AADManagedIdentitySignInLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AADManagedIdentitySignInLogs`
- **Entity mappings:** Account:FullName -> `ServicePrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
AADManagedIdentitySignInLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where isnotempty(IPAddress) and ipv4_is_private(IPAddress) == false
| project TimeGenerated, ServicePrincipalName, AppId, IPAddress, ResourceDisplayName, ManagedServiceIdentity, ClientCredentialType
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude documented workloads using public egress endpoints by adding their addresses to a scoped allow-list.

## Analyst Triage Steps
1. Compare the managed identity sign-in originating outside azure ranges control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to managed identity sign-in originating outside azure ranges, then verify logging and alerts remain enabled.
