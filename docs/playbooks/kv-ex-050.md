# [KV-EX-050] Sudden Provisioning of High-Core GPU VMs in Unusual Region

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1496
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for Sudden Provisioning of High-Core GPU VMs in Unusual Region using AzureActivity (MITRE ATT&CK T1496), correlating Account (Caller); IP (CallerIpAddress).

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
| summarize TimeGenerated = max(TimeGenerated), VMs = count(), ResourceGroups = dcount(ResourceGroup) by Caller, CallerIpAddress
| where VMs >= 3
| project TimeGenerated, Caller, CallerIpAddress, VMs, ResourceGroups
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved AI and rendering workloads must use a documented landing zone and registered deployment service principal.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
