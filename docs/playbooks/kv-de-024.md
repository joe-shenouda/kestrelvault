# [KV-DE-024] Azure Network Security Group Flow Logs Disabled

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001, T1562.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Network Security Group Flow Logs Disabled. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.NETWORK/NETWORKWATCHERS/FLOWLOGS/WRITE", "MICROSOFT.NETWORK/NETWORKWATCHERS/FLOWLOGS/DELETE")
| where OperationNameValue has "DELETE" or tostring(Properties) has_any ("\"enabled\":false", "Disabled", "disabled", "enabled")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching azure network security group flow logs disabled and record every approved exception in change control.

## Analyst Triage Steps
1. Review the azure network security group flow logs disabled network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for azure network security group flow logs disabled.
