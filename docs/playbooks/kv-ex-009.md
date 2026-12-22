# [KV-EX-009] High-Volume Blob Exfiltration to Untrusted External IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1530
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
High-Volume Blob Exfiltration to Untrusted External IP. Analyzes StorageBlobLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Downloads = count(), Bytes = sum(ResponseBodySize), Accounts = dcount(AccountName), AccountList = make_set(AccountName, 5) by CallerIpAddress
| where Downloads >= 100 or Bytes >= 100000000
| project TimeGenerated = now(), CallerIpAddress, Downloads, Bytes, Accounts, AccountList
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add approved backup, CDN and analytics egress addresses to kv_trusted_ips after data-owner review.

## Analyst Triage Steps
1. Assess the scope of the high-volume blob exfiltration to untrusted external ip event by identifying affected data, destinations, accounts, and recovery points.
2. Correlate the mapped entities with storage, mail, endpoint, and network telemetry to confirm whether data left the organization or recovery was impaired.

## Containment Steps
1. Contain the source and destination of high-volume blob exfiltration to untrusted external ip, disable compromised accounts, and block external transfer endpoints.
2. Preserve evidence, validate backup and recovery integrity, and escalate to the incident response and data-protection process.
