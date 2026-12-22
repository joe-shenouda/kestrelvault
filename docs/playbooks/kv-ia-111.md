# [KV-IA-111] Azure Function Admin Key Invocation From Unknown Network

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1190, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Azure Function Admin Key Invocation From Unknown Network using FunctionAppLogs (MITRE ATT&CK T1190, T1562.001), correlating Host (AppName).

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
| summarize TimeGenerated = max(TimeGenerated), Invocations = count(), Functions = dcount(FunctionName), Instances = dcount(HostInstanceId) by AppName
| where Invocations >= 5
| project TimeGenerated, AppName, Invocations, Functions, Instances
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude approved key-rotation jobs and health probes by function name and scheduled window.

## Analyst Triage Steps
1. Inspect the triggering FunctionAppLogs record(s) and pivot on AppName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting FunctionAppLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
