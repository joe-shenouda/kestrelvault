# [KV-CA-107] Azure Automation Runbook Exporting Credential Assets

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001, T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Automation Runbook Exporting Credential Assets. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.AUTOMATION/AUTOMATIONACCOUNTS/CREDENTIALS/", "MICROSOFT.AUTOMATION/AUTOMATIONACCOUNTS/CERTIFICATES/", "MICROSOFT.AUTOMATION/AUTOMATIONACCOUNTS/VARIABLES/")
| where OperationNameValue has_any ("LIST", "READ", "RUNBOOK", "JOB") or ActivityStatusValue in~ ("Succeeded", "Success")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, ActivityStatusValue
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching azure automation runbook exporting credential assets and record every approved exception in change control.

## Analyst Triage Steps
1. Review the azure automation runbook exporting credential assets network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for azure automation runbook exporting credential assets.
