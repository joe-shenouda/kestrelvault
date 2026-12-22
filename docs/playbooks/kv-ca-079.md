# [KV-CA-079] Directory Replication Request From Non-Domain Controller Host

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1003.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Detects directory replication calls initiated by accounts outside approved domain controllers and sync servers.

## Required Telemetry
- **Connectors:** Microsoft Sentinel
- **Tables:** `IdentityDirectoryEvents`
- **Entity mappings:** Account:Name -> `AccountName`, Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
let ApprovedSync = _GetWatchlist('kv_approved_automation') | project AccountName = tostring(PrincipalName);
IdentityDirectoryEvents
| where Timestamp > ago(1h) and ActionType == "Directory Services replication"
| where AccountName !in~ (ApprovedSync) and not(AccountName endswith "$")
| project Timestamp, AccountName, DeviceName, DestinationDeviceName, IPAddress
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_automation`
- **Guidance:** Add Entra Connect sync accounts to kv_approved_automation.

## Analyst Triage Steps
1. Verify whether AccountName recently received replication permissions on the domain.

## Containment Steps
1. Isolate DeviceName, revoke account privileges, and plan KRBTGT double-rotation.
