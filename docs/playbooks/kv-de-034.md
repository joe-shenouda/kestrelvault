# [KV-DE-034] Azure WAF Switched From Prevention to Detection Mode

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1190, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure WAF Switched From Prevention to Detection Mode. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has "MICROSOFT.NETWORK/APPLICATIONGATEWAYS/WRITE"
| where tostring(Properties) has_any ("Detection", "detection", "WafMode", "firewallPolicy")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** WAF mode changes require application-owner approval and should never downgrade production gateways to Detection mode.

## Analyst Triage Steps
1. Review the azure waf switched from prevention to detection mode network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for azure waf switched from prevention to detection mode.
