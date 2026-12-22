# [KV-IA-105] Network Security Group Opened Management Ports to Internet

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1562.007, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Network Security Group Opened Management Ports to Internet. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue =~ "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE"
| where ActivityStatusValue in~ ("Succeeded", "Accepted")
| where tostring(Properties) has_any ("3389", "22", "0.0.0.0/0", "Internet", "Any")
| project TimeGenerated, Caller, CallerIpAddress, ResourceGroup, Resource, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude infrastructure-as-code service principals in kv_approved_automation after reviewing their NSG policy.

## Analyst Triage Steps
1. Review the network security group opened management ports to internet network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for network security group opened management ports to internet.
