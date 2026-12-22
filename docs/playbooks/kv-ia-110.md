# [KV-IA-110] Azure API Management Subscription Key Enumeration Burst

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1190, T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Azure API Management Subscription Key Enumeration Burst using ApiManagementGatewayLogs (MITRE ATT&CK T1190, T1098.003), correlating IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure API Management
- **Tables:** `ApiManagementGatewayLogs`
- **Entity mappings:** IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
ApiManagementGatewayLogs
| where TimeGenerated > ago(1h)
| where ResponseCode in (401, 403)
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), SubscriptionKeys = dcount(tostring(ApimSubscriptionId)), Operations = dcount(OperationName), Urls = dcount(Url) by CallerIpAddress
| where Failures >= 20 and SubscriptionKeys >= 5
| project TimeGenerated, CallerIpAddress, Failures, SubscriptionKeys, Operations, Urls
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Penetration tests against API Management must be scheduled and allow-listed by source IP.

## Analyst Triage Steps
1. Inspect the triggering ApiManagementGatewayLogs record(s) and pivot on CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting ApiManagementGatewayLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
