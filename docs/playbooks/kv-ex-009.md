# [KV-EX-009] High-Volume Blob Exfiltration to Untrusted External IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1530
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for High-Volume Blob Exfiltration to Untrusted External IP using StorageBlobLogs (MITRE ATT&CK T1530), correlating IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Storage
- **Tables:** `StorageBlobLogs`
- **Entity mappings:** IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
StorageBlobLogs
| where TimeGenerated > ago(1h)
| where OperationName has_any ("GetBlob", "GetBlobProperties") and StatusCode == 200
| where isnotempty(CallerIpAddress) and CallerIpAddress !in (TrustedIPs)
| summarize TimeGenerated = max(TimeGenerated), Downloads = count(), Bytes = sum(ResponseBodySize), Accounts = dcount(AccountName), AccountList = make_set(AccountName, 5) by CallerIpAddress
| where Downloads >= 100 or Bytes >= 100000000
| project TimeGenerated, CallerIpAddress, Downloads, Bytes, Accounts, AccountList
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add approved backup, CDN and analytics egress addresses to kv_trusted_ips after data-owner review.

## Analyst Triage Steps
1. Inspect the triggering StorageBlobLogs record(s) and pivot on CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting StorageBlobLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
