# [KV-EX-014] Key Vault Soft-Delete or Purge Protection Tampered

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1555.006, T1490
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Key Vault Soft-Delete or Purge Protection Tampered. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.KEYVAULT/VAULTS/WRITE", "MICROSOFT.KEYVAULT/VAULTS/PURGE/ACTION", "MICROSOFT.KEYVAULT/VAULTS/DELETE")
| where tostring(Properties) has_any ("enableSoftDelete", "enablePurgeProtection", "softDelete", "purgeProtection")
| where tostring(Properties) has_any ("false", "Disabled", "disabled")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Soft-delete and purge protection must stay enabled; any approved lab exception requires security sign-off.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the key vault soft-delete or purge protection tampered alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the key vault soft-delete or purge protection tampered event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to key vault soft-delete or purge protection tampered, then rotate credentials used on the host.
