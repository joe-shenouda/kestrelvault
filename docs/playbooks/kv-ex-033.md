# [KV-EX-033] Bulk Deletion of Azure Storage Containers or Blobs

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for Bulk Deletion of Azure Storage Containers or Blobs using StorageBlobLogs (MITRE ATT&CK T1485), correlating IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Storage
- **Tables:** `StorageBlobLogs`
- **Entity mappings:** IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
StorageBlobLogs
| where TimeGenerated > ago(1h)
| where OperationName has_any ("DeleteBlob", "DeleteContainer", "DeleteBlobSnapshot") and StatusCode in (200, 202, 204)
| summarize TimeGenerated = max(TimeGenerated), Deletions = count(), Objects = dcount(Uri), Containers = dcount(ObjectKey) by CallerIpAddress, AccountName, AuthenticationType
| where Deletions >= 20
| project TimeGenerated, CallerIpAddress, AccountName, Deletions, Objects, Containers
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved lifecycle expiration and data-retention jobs must be registered by storage owner and service principal.

## Analyst Triage Steps
1. Inspect the triggering StorageBlobLogs record(s) and pivot on CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting StorageBlobLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
