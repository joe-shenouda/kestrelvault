# [KV-PE-118] Unauthorized Modification of Public Azure DNS Zone Records

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1584.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized Modification of Public Azure DNS Zone Records. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has "MICROSOFT.NETWORK/DNSZONES/" and OperationNameValue has "WRITE"
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Public DNS record changes must flow through the approved DNS pipeline and be correlated with a DNS change ticket.

## Analyst Triage Steps
1. Review the unauthorized modification of public azure dns zone records network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for unauthorized modification of public azure dns zone records.
