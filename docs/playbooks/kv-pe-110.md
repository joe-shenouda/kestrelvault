# [KV-PE-110] Azure SQL Firewall Rule Added Allowing External IP Access

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1562.007
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure SQL Firewall Rule Added Allowing External IP Access. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has "MICROSOFT.SQL/SERVERS/FIREWALLRULES/WRITE"
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| where tostring(Properties) has_any ("0.0.0.0", "255.255.255.255", "startIpAddress", "endIpAddress")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Azure SQL firewall rules must use narrow approved ranges; Allow Azure services or broad ranges require security exception.

## Analyst Triage Steps
1. Review the azure sql firewall rule added allowing external ip access network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for azure sql firewall rule added allowing external ip access.
