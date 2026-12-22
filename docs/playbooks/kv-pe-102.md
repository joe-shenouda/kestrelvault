# [KV-PE-102] Azure Logic App Workflow Altered With External HTTP Action

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Logic App Workflow Altered With External HTTP Action. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.LOGIC/WORKFLOWS/WRITE", "MICROSOFT.LOGIC/WORKFLOWS/TRIGGERS/WRITE", "MICROSOFT.LOGIC/WORKFLOWS/ACTIONS/WRITE")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| where tostring(Properties) has_any ("http://", "https://", "Http", "HTTP", "ApiConnection")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Logic App workflows must be deployed from source control, and outbound HTTP actions require DLP and owner approval.

## Analyst Triage Steps
1. Review the azure logic app workflow altered with external http action network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for azure logic app workflow altered with external http action.
