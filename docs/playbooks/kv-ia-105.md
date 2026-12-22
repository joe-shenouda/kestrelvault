# [KV-IA-105] Network Security Group Opened Management Ports to Internet

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1562.007, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Scheduled InitialAccess detection for Network Security Group Opened Management Ports to Internet using AzureActivity (MITRE ATT&CK T1562.007, T1562.001), correlating Account (Caller); IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue =~ "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE"
| where ActivityStatusValue in~ ("Succeeded", "Accepted")
| where tostring(Properties) has_any ("3389", "22", "0.0.0.0/0", "Internet", "Any")
| project TimeGenerated, Caller, CallerIpAddress, ResourceGroup, Resource, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude infrastructure-as-code service principals in kv_approved_automation after reviewing their NSG policy.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
