# [KV-EX-033] Bulk Deletion of Azure Storage Containers or Blobs

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Deletion of Azure Storage Containers or Blobs. Analyzes StorageBlobLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Storage
- **Tables:** `StorageBlobLogs`
- **Entity mappings:** IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
StorageBlobLogs
| where TimeGenerated > ago(1h)
| where OperationName has_any ("DeleteBlob", "DeleteContainer", "DeleteBlobSnapshot") and StatusCode in (200, 202, 204)
| summarize Deletions = count(), Objects = dcount(Uri), Containers = dcount(ObjectKey) by CallerIpAddress, AccountName, AuthenticationType
| where Deletions >= 20
| project TimeGenerated = now(), CallerIpAddress, AccountName, Deletions, Objects, Containers
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved lifecycle expiration and data-retention jobs must be registered by storage owner and service principal.

## Analyst Triage Steps
1. Compare the bulk deletion of azure storage containers or blobs control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to bulk deletion of azure storage containers or blobs, then verify logging and alerts remain enabled.
