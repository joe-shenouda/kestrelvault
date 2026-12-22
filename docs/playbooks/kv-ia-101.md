# [KV-IA-101] High-Volume Anonymous Read Against Public Azure Blob Storage

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Detects external unauthenticated IPs performing bulk blob reads on Azure Storage accounts.

## Required Telemetry
- **Connectors:** Azure Storage
- **Tables:** `StorageBlobLogs`
- **Entity mappings:** IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
StorageBlobLogs
| where TimeGenerated > ago(1h) and AuthenticationType =~ "Anonymous" and OperationName =~ "GetBlob"
| summarize ReadCount = count(), Accounts = make_set(AccountName, 5) by CallerIpAddress
| where ReadCount >= 50
| project CallerIpAddress, ReadCount, Accounts
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude designated public static web asset storage accounts.

## Analyst Triage Steps
1. Check container access level and inspect accessed blob paths.

## Containment Steps
1. Disable public blob access on the affected storage account.
