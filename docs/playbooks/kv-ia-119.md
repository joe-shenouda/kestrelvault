# [KV-IA-119] Azure Bastion Session Established From Unrecognized Network

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1133, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Bastion Session Established From Unrecognized Network. The rule analyzes MicrosoftAzureBastionAuditLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Bastion
- **Tables:** `MicrosoftAzureBastionAuditLogs`
- **Entity mappings:** Account:FullName -> `UserEmail`, IP:Address -> `ClientIpAddress`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
MicrosoftAzureBastionAuditLogs
| where TimeGenerated > ago(1h)
| where isnotempty(ClientIpAddress) and ClientIpAddress !in (TrustedIPs)
| project TimeGenerated, UserName, UserEmail, ClientIpAddress, TargetResourceId, TargetVMIPAddress, OperationName
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add known corporate and support-provider egress addresses to kv_trusted_ips after review.

## Analyst Triage Steps
1. Review the azure bastion session established from unrecognized network network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for azure bastion session established from unrecognized network.
