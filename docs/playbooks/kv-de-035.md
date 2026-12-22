# [KV-DE-035] Azure Firewall Rule Added Permitting Broad Egress

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.007
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Firewall Rule Added Permitting Broad Egress. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.NETWORK/FIREWALLPOLICIES/RULEGROUPS/RULES/WRITE", "MICROSOFT.NETWORK/AZUREFIREWALLS/WRITE", "MICROSOFT.NETWORK/FIREWALLPOLICIES/WRITE")
| where tostring(Properties) has_any ("0.0.0.0/0", "\"*\"", "Any", "Internet", "Allow")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Broad Azure Firewall egress rules require network-security approval and a documented destination allow-list.

## Analyst Triage Steps
1. Review the azure firewall rule added permitting broad egress network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for azure firewall rule added permitting broad egress.
