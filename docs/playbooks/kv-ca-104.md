# [KV-CA-104] Bulk Enumeration of Azure Storage Account Access Keys

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Enumeration of Azure Storage Account Access Keys. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue =~ "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION"
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| summarize KeyListings = count(), StorageAccounts = dcount(Resource), Accounts = make_set(Resource, 5) by Caller, CallerIpAddress
| where StorageAccounts >= 2
| project TimeGenerated = now(), Caller, CallerIpAddress, KeyListings, StorageAccounts, Accounts
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Register approved key-rotation automation callers in kv_approved_automation and document the rotation schedule.

## Analyst Triage Steps
1. Compare the bulk enumeration of azure storage account access keys control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to bulk enumeration of azure storage account access keys, then verify logging and alerts remain enabled.
