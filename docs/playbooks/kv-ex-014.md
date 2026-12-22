# [KV-EX-014] Key Vault Soft-Delete or Purge Protection Tampered

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1555.006, T1490
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Exfiltration detection for Key Vault Soft-Delete or Purge Protection Tampered using AzureActivity (MITRE ATT&CK T1555.006, T1490), correlating Account (Caller); IP (CallerIpAddress).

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
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
