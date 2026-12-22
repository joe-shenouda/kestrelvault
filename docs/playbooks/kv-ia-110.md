# [KV-IA-110] Azure API Management Subscription Key Enumeration Burst

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1190, T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Azure API Management Subscription Key Enumeration Burst. The rule analyzes ApiManagementGatewayLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure API Management
- **Tables:** `ApiManagementGatewayLogs`
- **Entity mappings:** IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
ApiManagementGatewayLogs
| where TimeGenerated > ago(1h)
| where ResponseCode in (401, 403)
| summarize Failures = count(), SubscriptionKeys = dcount(tostring(ApimSubscriptionId)), Operations = dcount(OperationName), Urls = dcount(Url) by CallerIpAddress
| where Failures >= 20 and SubscriptionKeys >= 5
| project TimeGenerated = now(), CallerIpAddress, Failures, SubscriptionKeys, Operations, Urls
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Penetration tests against API Management must be scheduled and allow-listed by source IP.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the azure api management subscription key enumeration burst alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the azure api management subscription key enumeration burst event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to azure api management subscription key enumeration burst, then rotate credentials used on the host.
