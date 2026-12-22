# [KV-IA-111] Azure Function Admin Key Invocation From Unknown Network

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1190, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Function Admin Key Invocation From Unknown Network. The rule analyzes FunctionAppLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure App Service
- **Tables:** `FunctionAppLogs`
- **Entity mappings:** Host:HostName -> `AppName`

## Detection Query (KQL)
```kql
FunctionAppLogs
| where TimeGenerated > ago(1h)
| where Message has_any ("admin", "master key", "host key", "401", "403")
    or Level in~ ("Error", "Critical")
| summarize Invocations = count(), Functions = dcount(FunctionName), Instances = dcount(HostInstanceId) by AppName
| where Invocations >= 5
| project TimeGenerated = now(), AppName, Invocations, Functions, Instances
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude approved key-rotation jobs and health probes by function name and scheduled window.

## Analyst Triage Steps
1. Review the azure function admin key invocation from unknown network network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for azure function admin key invocation from unknown network.
