# [KV-PE-120] Security Baseline Azure Policy Exemption Created at Broad Scope

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Security Baseline Azure Policy Exemption Created at Broad Scope. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.AUTHORIZATION/POLICYEXEMPTIONS/WRITE", "MICROSOFT.AUTHORIZATION/POLICYEXEMPTIONS/CREATE")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, ResourceId, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Policy exemptions require the resource owner, security architecture approval, an expiry date, and a documented compensating control.

## Analyst Triage Steps
1. Compare the security baseline azure policy exemption created at broad scope control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to security baseline azure policy exemption created at broad scope, then verify logging and alerts remain enabled.
