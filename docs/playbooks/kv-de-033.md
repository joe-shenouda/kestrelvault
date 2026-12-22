# [KV-DE-033] Kubernetes Audit Logging Policy Weakened on Cluster

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled DefenseEvasion detection for Kubernetes Audit Logging Policy Weakened on Cluster using AzureActivity (MITRE ATT&CK T1562.008), correlating Account (Caller); IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has "MICROSOFT.CONTAINERSERVICE/MANAGEDCLUSTERS/WRITE"
| where tostring(Properties) has_any ("audit", "Audit", "auditPolicy", "disable", "Disabled")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** AKS audit policy changes must go through platform change control and preserve audit logging for security namespaces.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
