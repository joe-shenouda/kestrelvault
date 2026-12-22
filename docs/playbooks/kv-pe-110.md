# [KV-PE-110] Azure SQL Firewall Rule Added Allowing External IP Access

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1562.007
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Azure SQL Firewall Rule Added Allowing External IP Access using AzureActivity (MITRE ATT&CK T1562.007), correlating Account (Caller); IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has "MICROSOFT.SQL/SERVERS/FIREWALLRULES/WRITE"
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| where tostring(Properties) has_any ("0.0.0.0", "255.255.255.255", "startIpAddress", "endIpAddress")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Azure SQL firewall rules must use narrow approved ranges; Allow Azure services or broad ranges require security exception.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
