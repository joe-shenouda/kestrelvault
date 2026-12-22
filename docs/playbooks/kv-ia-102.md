# [KV-IA-102] Shared Access Signature Token Used From Untrusted External IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Shared Access Signature Token Used From Untrusted External IP. The rule analyzes StorageBlobLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Requests = count(), Accounts = dcount(AccountName), AccountList = make_set(AccountName, 5), Operations = dcount(OperationName) by CallerIpAddress
| where Requests >= 10
| project TimeGenerated = now(), CallerIpAddress, Requests, Accounts, AccountList, Operations
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add approved partner and automation egress addresses to kv_trusted_ips and shorten SAS lifetimes at issuance.

## Analyst Triage Steps
1. Verify with the account owner whether the shared access signature token used from untrusted external ip activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to shared access signature token used from untrusted external ip.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with shared access signature token used from untrusted external ip, and block confirmed malicious infrastructure.
