# [KV-CA-050] High-Frequency HTTP 401 Failures Against Cloud Management API

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.001, T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
High-Frequency HTTP 401 Failures Against Cloud Management API. The rule analyzes ApiManagementGatewayLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure API Management
- **Tables:** `ApiManagementGatewayLogs`
- **Entity mappings:** IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
ApiManagementGatewayLogs
| where TimeGenerated > ago(1h)
| where ResponseCode == 401
| summarize Failures = count(), Operations = dcount(OperationName), Subscriptions = dcount(tostring(ApimSubscriptionId)), Urls = dcount(Url) by CallerIpAddress
| where Failures >= 25
| project TimeGenerated = now(), CallerIpAddress, Failures, Operations, Subscriptions, Urls
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching high-frequency http 401 failures against cloud management api and record every approved exception in change control.

## Analyst Triage Steps
1. Review the high-frequency http 401 failures against cloud management api network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for high-frequency http 401 failures against cloud management api.
