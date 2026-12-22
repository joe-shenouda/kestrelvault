# [KV-EX-048] Customer-Managed Key Revoked on Production Storage

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1486
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Customer-Managed Key Revoked on Production Storage. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.KEYVAULT/VAULTS/KEYS/WRITE", "MICROSOFT.KEYVAULT/VAULTS/KEYS/DELETE")
| where OperationNameValue has "DELETE" or tostring(Properties) has_any ("false", "Disabled", "disabled")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Customer-managed key rotation and revocation must follow the key-management runbook with data-owner approval.

## Analyst Triage Steps
1. Compare the customer-managed key revoked on production storage control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to customer-managed key revoked on production storage, then verify logging and alerts remain enabled.
