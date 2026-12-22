# [KV-EX-050] Sudden Provisioning of High-Core GPU VMs in Unusual Region

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1496
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Sudden Provisioning of High-Core GPU VMs in Unusual Region. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue =~ "MICROSOFT.COMPUTE/VIRTUALMACHINES/WRITE"
| where tostring(Properties) has_any ("Standard_NC", "Standard_ND", "Standard_NV", "Standard_HB", "Standard_HC", "GPU", "NVIDIA") or Resource has_any ("GPU", "gpu", "NC", "NV")
| summarize VMs = count(), ResourceGroups = dcount(ResourceGroup) by Caller, CallerIpAddress
| where VMs >= 3
| project TimeGenerated = now(), Caller, CallerIpAddress, VMs, ResourceGroups
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved AI and rendering workloads must use a documented landing zone and registered deployment service principal.

## Analyst Triage Steps
1. Review the sudden provisioning of high-core gpu vms in unusual region alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate sudden provisioning of high-core gpu vms in unusual region and determine scope.

## Containment Steps
1. Contain the affected entity associated with sudden provisioning of high-core gpu vms in unusual region using the least disruptive control and preserve evidence.
2. Remediate the root cause for sudden provisioning of high-core gpu vms in unusual region, rotate exposed credentials, and document the validation outcome.
