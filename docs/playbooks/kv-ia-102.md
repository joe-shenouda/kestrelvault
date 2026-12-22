# [KV-IA-102] Shared Access Signature Token Used From Untrusted External IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Shared Access Signature Token Used From Untrusted External IP using StorageBlobLogs (MITRE ATT&CK T1190), correlating IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Storage
- **Tables:** `StorageBlobLogs`
- **Entity mappings:** IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
StorageBlobLogs
| where TimeGenerated > ago(1h)
| where AuthenticationType =~ "SAS"
| where isnotempty(CallerIpAddress) and CallerIpAddress !in (TrustedIPs)
| summarize TimeGenerated = max(TimeGenerated), Requests = count(), Accounts = dcount(AccountName), AccountList = make_set(AccountName, 5), Operations = dcount(OperationName) by CallerIpAddress
| where Requests >= 10
| project TimeGenerated, CallerIpAddress, Requests, Accounts, AccountList, Operations
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add approved partner and automation egress addresses to kv_trusted_ips and shorten SAS lifetimes at issuance.

## Analyst Triage Steps
1. Inspect the triggering StorageBlobLogs record(s) and pivot on CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting StorageBlobLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
