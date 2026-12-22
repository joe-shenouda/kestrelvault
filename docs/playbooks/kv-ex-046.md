# [KV-EX-046] Public Azure DNS Zone Deleted Outside Change Window

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Public Azure DNS Zone Deleted Outside Change Window. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has "MICROSOFT.NETWORK/DNSZONES/DELETE"
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, ActivityStatusValue
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** DNS zone deletion requires an approved decommission ticket and confirmation that no production records remain.

## Analyst Triage Steps
1. Review the public azure dns zone deleted outside change window network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for public azure dns zone deleted outside change window.
